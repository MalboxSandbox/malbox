//! Downstream registration and capability checks for `register_provider!`.

#[path = "ui/support/provider.rs"]
mod provider;

use async_trait::async_trait;
use futures::executor::block_on;
use malbox_machinery::provider::TomlValue;
use malbox_machinery::{
    CaptureError, CaptureSession, ControlChannel, Introspection, IntrospectionError,
    IntrospectionSession, IntrospectionTarget, Machine, MachineId, PacketCapture, XenDomainId,
    create_provider, register_provider,
};
use provider::Provider;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;

register_provider!(Provider, name = "alloc-only", capabilities = []);
register_provider!(
    Provider,
    name = "capture-test",
    capabilities = [PacketCapture]
);

#[async_trait]
impl PacketCapture for Provider {
    async fn start_capture(
        &self,
        _machine: &Machine,
        _output: &Path,
        _control: &ControlChannel,
    ) -> Result<Box<dyn CaptureSession>, CaptureError> {
        Err(CaptureError::Disabled)
    }
}
register_provider!(
    Provider,
    name = "vmi-test",
    capabilities = [Introspection, Snapshot,],
);

#[async_trait]
impl Introspection for Provider {
    async fn open_session(
        &self,
        machine: &Machine,
    ) -> Result<Box<dyn IntrospectionSession>, IntrospectionError> {
        if machine.id().0 != "analysis-vm" {
            return Err(IntrospectionError::Unavailable(machine.id().clone()));
        }
        Ok(Box::new(Session(IntrospectionTarget::Xen {
            domid: XenDomainId::try_from(17)?,
        })))
    }
}

struct Session(IntrospectionTarget);

#[async_trait]
impl IntrospectionSession for Session {
    async fn target(&self) -> Result<&IntrospectionTarget, IntrospectionError> {
        Ok(&self.0)
    }

    async fn close(self: Box<Self>) -> Result<(), IntrospectionError> {
        Ok(())
    }
}

#[test]
fn empty_registration_hides_implemented_capabilities() {
    let handle = create_provider("alloc-only", &TomlValue::Table(toml::Table::new()))
        .expect("allocation-only provider");
    assert_eq!(handle.name(), "alloc-only");
    assert_eq!(handle.list_capabilities(), ["allocate"]);
    assert!(handle.has_capability("allocate"));
    assert!(Arc::ptr_eq(&handle.allocate(), &handle.allocate()));
    assert!(handle.snapshot().is_none());
    assert!(handle.clone_capability().is_none());
    assert!(handle.migrate().is_none());
    assert!(handle.guest_access().is_none());
    assert!(handle.introspection().is_none());
    assert!(handle.packet_capture().is_none());
    assert!(handle.network_control().is_none());
    for name in [
        "snapshot",
        "clone",
        "migrate",
        "guest_access",
        "introspection",
        "packet_capture",
        "network_control",
        "unknown",
        "Allocate",
    ] {
        assert!(!handle.has_capability(name), "{name}");
    }
}

#[test]
fn advertised_introspection_outlives_the_handle() {
    let handle = create_provider("vmi-test", &TomlValue::Table(toml::Table::new()))
        .expect("introspection provider");
    assert_eq!(
        handle.list_capabilities(),
        ["allocate", "snapshot", "introspection"]
    );
    for name in ["allocate", "snapshot", "introspection"] {
        assert!(handle.has_capability(name), "{name}");
    }
    for name in [
        "clone",
        "migrate",
        "guest_access",
        "network_control",
        "unknown",
        "Introspection",
    ] {
        assert!(!handle.has_capability(name), "{name}");
    }
    assert!(handle.clone_capability().is_none());
    assert!(handle.migrate().is_none());
    assert!(handle.guest_access().is_none());
    let introspection = handle.introspection().expect("advertised introspection");
    assert!(std::ptr::addr_eq(
        Arc::as_ptr(&introspection),
        Arc::as_ptr(&handle.allocate()),
    ));
    assert!(std::ptr::addr_eq(
        Arc::as_ptr(&introspection),
        Arc::as_ptr(&handle.snapshot().expect("advertised snapshot")),
    ));
    drop(handle);

    block_on(async {
        let other = Machine::new(MachineId::from("other"));
        assert!(matches!(
            introspection.open_session(&other).await,
            Err(IntrospectionError::Unavailable(id)) if &id == other.id()
        ));

        let machine = Machine::new(MachineId::from("analysis-vm"));
        let session = introspection
            .open_session(&machine)
            .await
            .expect("eligible machine");
        assert!(matches!(
            session.target().await,
            Ok(IntrospectionTarget::Xen { domid }) if domid.get() == 17
        ));
        session.close().await.expect("close session");
    });
}

#[test]
fn advertised_packet_capture_is_listed_last() {
    let handle = create_provider("capture-test", &TomlValue::Table(toml::Table::new()))
        .expect("capture provider");
    assert_eq!(handle.list_capabilities(), ["allocate", "packet_capture"]);
    assert!(handle.has_capability("packet_capture"));
    assert!(handle.introspection().is_none());
    let capture = handle.packet_capture().expect("advertised packet capture");
    let machine = Machine::new(MachineId::from("vm"));
    let control = ControlChannel {
        host: IpAddr::V4(Ipv4Addr::LOCALHOST),
        ports: Vec::new(),
    };
    assert!(matches!(
        block_on(capture.start_capture(&machine, Path::new("x.pcap"), &control)),
        Err(CaptureError::Disabled)
    ));
}

#[test]
fn xen_domain_ids_exclude_dom0_and_reserved_values() {
    for value in [1, 0x7fef] {
        let id = XenDomainId::try_from(value).expect("valid Xen guest domain");
        assert_eq!(id.get(), value);
    }
    for value in [0, 0x7ff0, 0x7fff, u16::MAX] {
        assert!(matches!(
            XenDomainId::try_from(value),
            Err(IntrospectionError::InvalidXenDomainId(id)) if id == value
        ));
    }
}

#[test]
fn invalid_capability_lists_fail_to_compile() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui/*.rs");
}
