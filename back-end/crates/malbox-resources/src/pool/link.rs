//! Connecting machines to a link before they boot. Every boot goes through
//! [`MachinePool::boot_open`] or [`MachinePool::start_and_wait`].

use super::{DbMachine, MachinePool, runtime_machine};
use crate::error::{ResourceError, Result};
use async_trait::async_trait;
use malbox_database::repositories::snapshots::MachineSnapshot;
use malbox_machinery::{
    LinkInfo, LinkMode, Machine as RuntimeMachine, NetworkError, ProviderHandle,
};
use std::net::IpAddr;
use tracing::info;

/// Told every address a booting machine gets, before anything connects to it.
#[async_trait]
pub trait AddressObserver: Send + Sync {
    /// The machine now has address `ip`, replacing any earlier one.
    ///
    /// # Errors
    ///
    /// An error abandons the boot and ends up in [`ResourceError::Link`].
    async fn address(&self, ip: IpAddr) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;
}

/// Connect `machine` to `link`. A provider without network control has only
/// its normal network, the open link.
async fn set_link(
    provider: &ProviderHandle,
    machine: &RuntimeMachine,
    link: LinkMode,
) -> Result<LinkInfo, NetworkError> {
    match provider.network_control() {
        Some(control) => control.set_link(machine, link).await,
        None if link == LinkMode::Open => Ok(LinkInfo::default()),
        None => Err(NetworkError::Unsupported {
            link,
            reason: "the provider cannot control machine networks".to_string(),
        }),
    }
}

/// Connect `machine` to `link`, calling `restore` once when it ran since its
/// last restore.
async fn set_link_restoring(
    provider: &ProviderHandle,
    machine: &RuntimeMachine,
    link: LinkMode,
    restore: impl Future<Output = Result<()>>,
) -> Result<LinkInfo> {
    let result = match set_link(provider, machine, link).await {
        Err(NetworkError::NotPristine(_)) => {
            restore.await?;
            set_link(provider, machine, link).await
        }
        result => result,
    };
    result.map_err(|e| link_error(provider, e))
}

fn link_error(provider: &ProviderHandle, error: NetworkError) -> ResourceError {
    match error {
        NetworkError::Unsupported { link, reason } => ResourceError::LinkUnsupported {
            provider: provider.name().to_string(),
            link,
            reason,
        },
        error => ResourceError::Link(Box::new(error)),
    }
}

/// Why the provider did not start a machine: the link may turn out not to be
/// supported only then.
pub(super) fn start_error(
    provider: &ProviderHandle,
    error: Box<dyn std::error::Error + Send + Sync>,
) -> ResourceError {
    match error.downcast::<NetworkError>() {
        Ok(error) => link_error(provider, *error),
        Err(error) => ResourceError::Provider(format!("Failed to start VM: {error}")),
    }
}

impl MachinePool {
    /// Connect a stopped machine to `link`.
    ///
    /// # Errors
    ///
    /// [`ResourceError::LinkUnsupported`] when the provider cannot give this
    /// machine the link, [`ResourceError::Link`] when connecting it fails.
    pub async fn connect(&self, machine: &RuntimeMachine, link: LinkMode) -> Result<LinkInfo> {
        set_link(&self.provider, machine, link)
            .await
            .map_err(|e| link_error(&self.provider, e))
    }

    /// Connect a leased machine restored to `snapshot` to `link`, restoring it
    /// again when the provider requires that.
    ///
    /// # Errors
    ///
    /// Fails like [`Self::connect`], when the machine has no provider id, and
    /// when the snapshot cannot be restored.
    pub async fn prepare_link(
        &self,
        db_machine: &DbMachine,
        snapshot: &MachineSnapshot,
        link: LinkMode,
    ) -> Result<LinkInfo> {
        let machine = runtime_machine(db_machine)?;
        let restore = async {
            info!(machine_id = snapshot.machine_id, %link, "Restoring the snapshot to change the link");
            let restored = self
                .restore_provider_snapshot(
                    snapshot.machine_id,
                    &machine.id().0,
                    &snapshot.provider_snapshot_id,
                )
                .await?;
            if restored {
                Ok(())
            } else {
                Err(ResourceError::SnapshotRestoreFailed {
                    id: snapshot.machine_id,
                    reason: "machine not found at provider".to_string(),
                })
            }
        };
        set_link_restoring(&self.provider, &machine, link, restore).await
    }

    /// Boot a machine on the open link, as provisioning needs: playbooks
    /// install packages.
    pub(crate) async fn boot_open(&self, machine: &RuntimeMachine) -> Result<()> {
        self.connect(machine, LinkMode::Open).await?;
        self.provider
            .allocate()
            .start(machine)
            .await
            .map_err(|e| start_error(&self.provider, e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_machinery::provider::{ProviderCapabilities, TomlValue};
    use malbox_machinery::{
        Allocate, CreateMachineParams, MachineId, NetworkControl, StopMode, create_provider,
    };
    use std::error::Error;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    type Res<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

    /// A provider that refuses to change links until `pristine`.
    #[derive(Default)]
    struct Fake {
        pristine: AtomicBool,
        calls: AtomicUsize,
    }

    impl Fake {
        #[expect(
            clippy::unnecessary_wraps,
            reason = "register_provider! requires a fallible constructor"
        )]
        fn new(_config: &TomlValue) -> std::result::Result<Self, std::io::Error> {
            Ok(Self::default())
        }
    }

    malbox_machinery::register_provider!(Fake, name = "link-test-plain", capabilities = []);

    #[async_trait]
    impl Allocate for Fake {
        async fn create(&self, _: &CreateMachineParams) -> Res<RuntimeMachine> {
            unimplemented!()
        }
        async fn destroy(&self, _: &RuntimeMachine) -> Res<()> {
            unimplemented!()
        }
        async fn start(&self, _: &RuntimeMachine) -> Res<()> {
            Ok(())
        }
        async fn stop(&self, _: &RuntimeMachine, _: StopMode) -> Res<()> {
            unimplemented!()
        }
        async fn list(&self) -> Res<Vec<RuntimeMachine>> {
            unimplemented!()
        }
    }

    #[async_trait]
    impl NetworkControl for Fake {
        async fn supported_links(&self) -> Result<Vec<LinkMode>, NetworkError> {
            unimplemented!()
        }
        async fn set_link(
            &self,
            machine: &RuntimeMachine,
            _: LinkMode,
        ) -> Result<LinkInfo, NetworkError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.pristine.load(Ordering::SeqCst) {
                Ok(LinkInfo {
                    interface: Some("br-test".to_string()),
                    ..LinkInfo::default()
                })
            } else {
                Err(NetworkError::NotPristine(machine.id().clone()))
            }
        }
    }

    fn controlled(fake: &Arc<Fake>) -> ProviderHandle {
        let allocate: Arc<dyn Allocate> = Arc::<Fake>::clone(fake);
        let control: Arc<dyn NetworkControl> = Arc::<Fake>::clone(fake);
        ProviderHandle::__from_registration(
            "fake",
            allocate,
            ProviderCapabilities {
                network_control: Some(control),
                ..ProviderCapabilities::default()
            },
        )
    }

    fn vm() -> RuntimeMachine {
        RuntimeMachine::new(MachineId::from("vm"))
    }

    #[tokio::test]
    async fn a_machine_that_ran_is_restored_once_and_connected() {
        let fake = Arc::new(Fake::default());
        let restores = AtomicUsize::new(0);
        let info = set_link_restoring(&controlled(&fake), &vm(), LinkMode::Closed, async {
            restores.fetch_add(1, Ordering::SeqCst);
            fake.pristine.store(true, Ordering::SeqCst);
            Ok(())
        })
        .await
        .expect("connected after the restore");
        assert_eq!(info.interface.as_deref(), Some("br-test"));
        assert_eq!(restores.load(Ordering::SeqCst), 1);
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_restore_that_does_not_help_is_not_repeated() {
        let fake = Arc::new(Fake::default());
        let error = set_link_restoring(&controlled(&fake), &vm(), LinkMode::Closed, async {
            Ok(())
        })
        .await
        .expect_err("still not pristine");
        assert!(matches!(error, ResourceError::Link(_)), "{error}");
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn providers_without_network_control_only_have_the_open_link() {
        let provider =
            create_provider("link-test-plain", &TomlValue::Table(toml::Table::default()))
                .expect("registered provider");
        assert!(set_link(&provider, &vm(), LinkMode::Open).await.is_ok());

        let error = set_link(&provider, &vm(), LinkMode::Closed)
            .await
            .map_err(|e| link_error(&provider, e))
            .expect_err("closed needs network control");
        assert!(
            matches!(
                &error,
                ResourceError::LinkUnsupported { provider, link: LinkMode::Closed, .. }
                    if provider == "link-test-plain"
            ),
            "{error}"
        );
    }
}
