//! Ansible provisioner for malbox.
//!
//! This crate provides a [`Provisioner`] implementation that runs Ansible
//! playbooks against allocated machines. It generates a dynamic inventory
//! when none is specified and forwards provisioner-specific configuration
//! as extra variables.

/// Error type for Ansible provisioning failures.
pub mod error;

use std::collections::HashMap;
use std::path::PathBuf;

use async_trait::async_trait;
use serde::Deserialize;
use tracing::{debug, info, warn};

use malbox_machinery::ManagementAccess;
use malbox_machinery::provisioner::config::deserialize;
use malbox_machinery::provisioner::{
    GuestTlsCredentials, ProvisionContext, ProvisionResult, ProvisionStatus, Provisioner,
    ProvisionerMetadata,
};

use crate::error::AnsibleError;

/// Resolved plugin info injected by the server.
#[derive(Debug, Deserialize, serde::Serialize)]
struct PluginInfo {
    binary: String,
    manifest: String,
    #[serde(default = "default_plugin_port")]
    port: u16,
}

fn default_plugin_port() -> u16 {
    50051
}

/// Configuration for the Ansible provisioner.
///
/// Deserialized from the TOML provisioner config block.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnsibleConfig {
    /// Path to the Ansible playbook to execute (required).
    playbook: PathBuf,

    /// Inventory source. Set to `"dynamic"` (the default) to auto-generate
    /// a temporary inventory containing the machine IP.
    #[serde(default = "default_inventory")]
    inventory: String,

    /// Extra variables passed to `ansible-playbook --extra-vars`.
    #[serde(default)]
    extra_vars: HashMap<String, String>,

    /// Resolved plugins from the server's plugin registry.
    /// Each key is a plugin name, value has `binary` and `manifest` paths.
    /// These are flattened into `extra_vars` as `{name}_binary` and `{name}_toml`.
    #[serde(default)]
    plugins: HashMap<String, PluginInfo>,

    /// Timeout in seconds for the ansible-playbook process.
    #[serde(default = "default_timeout")]
    timeout: u64,

    /// Path to the `ansible-playbook` binary.
    #[serde(default = "default_ansible_bin")]
    ansible_bin: String,

    /// How the dynamic inventory reaches Windows machines over `WinRM`.
    #[serde(default)]
    winrm: WinRmConfig,
}

fn default_inventory() -> String {
    "dynamic".to_string()
}

fn default_timeout() -> u64 {
    600
}

fn default_ansible_bin() -> String {
    "ansible-playbook".to_string()
}

/// `WinRM` connection settings the dynamic inventory uses for Windows machines.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WinRmConfig {
    /// Account Ansible logs in as.
    #[serde(default = "default_winrm_user")]
    user: String,

    /// File on the daemon host holding the account's password. Required to
    /// provision Windows machines through the dynamic inventory.
    #[serde(default)]
    password_file: Option<PathBuf>,

    /// Authentication transport (`ansible_winrm_transport`).
    #[serde(default)]
    transport: WinRmTransport,

    /// Whether to validate the machine's `WinRM` TLS certificate.
    #[serde(default)]
    cert_validation: CertValidation,
}

impl Default for WinRmConfig {
    fn default() -> Self {
        Self {
            user: default_winrm_user(),
            password_file: None,
            transport: WinRmTransport::default(),
            cert_validation: CertValidation::default(),
        }
    }
}

/// The account the bundled Packer templates create.
fn default_winrm_user() -> String {
    "Administrator".to_string()
}

/// Password-based `WinRM` authentication transports.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum WinRmTransport {
    /// HTTP basic authentication.
    Basic,
    /// NTLM, which works for local accounts without a domain.
    #[default]
    Ntlm,
    /// Kerberos, for domain accounts.
    Kerberos,
    /// `CredSSP`, which delegates credentials to the machine.
    Credssp,
}

impl WinRmTransport {
    /// Value of `ansible_winrm_transport`.
    fn as_str(self) -> &'static str {
        match self {
            Self::Basic => "basic",
            Self::Ntlm => "ntlm",
            Self::Kerberos => "kerberos",
            Self::Credssp => "credssp",
        }
    }
}

/// `WinRM` server certificate handling.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum CertValidation {
    /// Reject certificates that do not chain to a trusted CA.
    Validate,
    /// Accept any certificate, e.g. the self-signed one Packer-built images use.
    #[default]
    Ignore,
}

impl CertValidation {
    /// Value of `ansible_winrm_server_cert_validation`.
    fn as_str(self) -> &'static str {
        match self {
            Self::Validate => "validate",
            Self::Ignore => "ignore",
        }
    }
}

/// `WinRM` password read from `winrm.password_file`. Its `Debug` output is
/// redacted so it never reaches logs.
struct Password(String);

impl std::fmt::Debug for Password {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Password(<redacted>)")
    }
}

/// Read a password file, dropping the trailing line break editors add.
fn read_password_file(path: &std::path::Path) -> Result<Password, AnsibleError> {
    let content = std::fs::read_to_string(path).map_err(|e| {
        AnsibleError::Config(format!(
            "Cannot read winrm.password_file {}: {e}",
            path.display()
        ))
    })?;
    let password = content.trim_end_matches(['\r', '\n']);
    if password.is_empty() {
        return Err(AnsibleError::Config(format!(
            "winrm.password_file {} is empty",
            path.display()
        )));
    }
    Ok(Password(password.to_owned()))
}

/// Ansible provisioner.
///
/// Runs an Ansible playbook against the target machine using
/// `ansible-playbook`. When the inventory is set to `"dynamic"`, a temporary
/// inventory file is generated containing only the target machine.
#[derive(Debug)]
pub struct AnsibleProvisioner {
    config: AnsibleConfig,
    winrm_password: Option<Password>,
}

impl AnsibleProvisioner {
    /// Create a new Ansible provisioner from a TOML configuration value.
    ///
    /// Validates that the configured playbook path exists and reads the
    /// `WinRM` password file when one is configured.
    ///
    /// # Errors
    ///
    /// Fails if `config` does not deserialize into an Ansible configuration,
    /// the configured playbook does not exist, or `winrm.password_file` is
    /// unreadable or empty.
    pub fn new(
        config: &malbox_machinery::provisioner::TomlValue,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let config: AnsibleConfig = deserialize(config)?;

        if !config.playbook.exists() {
            return Err(Box::new(AnsibleError::Config(format!(
                "Playbook path does not exist: {}",
                config.playbook.display()
            ))));
        }

        let winrm_password = config
            .winrm
            .password_file
            .as_deref()
            .map(read_password_file)
            .transpose()?;

        Ok(Self {
            config,
            winrm_password,
        })
    }
}

/// Build the dynamic inventory for a machine, honouring its management access.
///
/// The inventory is YAML (written as JSON, a YAML subset) so credentials need
/// no INI quoting.
///
/// # Errors
///
/// Fails for a Windows machine reached over the network when no `WinRM`
/// password is configured.
fn inventory_content(
    context: &ProvisionContext,
    winrm: &WinRmConfig,
    winrm_password: Option<&Password>,
) -> Result<String, AnsibleError> {
    let ip = context.endpoint.address.to_string();
    let (host, vars) = match &context.access {
        ManagementAccess::ContainerEngine {
            container,
            engine_host,
        } => (
            container.clone(),
            serde_json::json!({
                "ansible_connection": "community.docker.docker_api",
                "ansible_docker_docker_host": engine_host,
            }),
        ),
        ManagementAccess::Network { port } => match context.endpoint.platform {
            malbox_machinery::Platform::Windows => {
                let password = winrm_password.ok_or_else(|| {
                    AnsibleError::Config(
                        "winrm.password_file is required to provision Windows machines \
                         with the dynamic inventory"
                            .to_string(),
                    )
                })?;
                (
                    ip,
                    serde_json::json!({
                        "ansible_connection": "winrm",
                        "ansible_winrm_transport": winrm.transport.as_str(),
                        "ansible_winrm_server_cert_validation": winrm.cert_validation.as_str(),
                        "ansible_port": port,
                        "ansible_user": winrm.user,
                        "ansible_password": password.0,
                    }),
                )
            }
            malbox_machinery::Platform::Linux => (ip, serde_json::json!({})),
        },
    };
    let mut hosts = serde_json::Map::new();
    hosts.insert(host, vars);
    Ok(serde_json::json!({ "malbox": { "hosts": hosts } }).to_string())
}

/// Extra variables for the playbook: the configured `extra_vars`, the
/// resolved plugins as a `guest_plugins` list to loop over, and the machine's
/// guest plugin credentials as `guest_tls` (`ca`, `cert`, `key`; PEM).
fn extra_vars(
    config: &AnsibleConfig,
    guest_tls: Option<&GuestTlsCredentials>,
) -> Result<serde_json::Value, serde_json::Error> {
    let mut vars = serde_json::to_value(&config.extra_vars)?;
    if !config.plugins.is_empty() {
        let guest_plugins: Vec<serde_json::Value> = config
            .plugins
            .iter()
            .map(|(name, plugin)| {
                debug!(
                    plugin = name.as_str(),
                    port = plugin.port,
                    binary = plugin.binary.as_str(),
                    manifest = plugin.manifest.as_str(),
                    "Including plugin in guest_plugins list"
                );
                serde_json::json!({
                    "name": name,
                    "binary": plugin.binary,
                    "toml": plugin.manifest,
                    "port": plugin.port,
                })
            })
            .collect();
        vars["guest_plugins"] = serde_json::Value::Array(guest_plugins);
    }
    if let Some(tls) = guest_tls {
        vars["guest_tls"] = serde_json::json!({
            "ca": tls.ca_pem,
            "cert": tls.cert_pem,
            "key": tls.key_pem,
        });
    }
    Ok(vars)
}

#[async_trait]
impl Provisioner for AnsibleProvisioner {
    #[tracing::instrument(skip_all, fields(playbook = %self.config.playbook.display(), machine_ip = %context.endpoint.address), err)]
    async fn provision(
        &self,
        context: &ProvisionContext,
    ) -> Result<ProvisionResult, Box<dyn std::error::Error + Send + Sync>> {
        // Determine inventory source.
        // If "dynamic", create a temp file describing how to reach the machine.
        let temp_inventory = if self.config.inventory == "dynamic" {
            let content =
                inventory_content(context, &self.config.winrm, self.winrm_password.as_ref())?;
            let temp = tempfile::Builder::new()
                .prefix("malbox-ansible-inventory-")
                .suffix(".yml")
                .tempfile()?;
            std::fs::write(temp.path(), &content)?;
            debug!(
                path = %temp.path().display(),
                platform = ?context.endpoint.platform,
                access = ?context.access,
                "Generated dynamic inventory"
            );
            Some(temp)
        } else {
            None
        };

        let inventory_path = match &temp_inventory {
            Some(temp) => temp.path().to_string_lossy().to_string(),
            None => self.config.inventory.clone(),
        };

        // Build the ansible-playbook command.
        let mut cmd = tokio::process::Command::new(&self.config.ansible_bin);
        cmd.env("ANSIBLE_STDOUT_CALLBACK", "json");
        cmd.arg("-i").arg(&inventory_path);
        cmd.arg(self.config.playbook.as_os_str());

        // Extra vars go through an owner-only temp file, never the command
        // line: they can carry the guest TLS private key. Kept alive until
        // ansible-playbook exits.
        let all_vars = extra_vars(&self.config, context.guest_tls.as_ref())?;
        let _vars_file = if all_vars == serde_json::json!({}) {
            None
        } else {
            let file = tempfile::Builder::new()
                .prefix("malbox-ansible-vars-")
                .suffix(".json")
                .tempfile()?;
            std::fs::write(file.path(), serde_json::to_string(&all_vars)?)?;
            let mut arg = std::ffi::OsString::from("@");
            arg.push(file.path());
            cmd.arg("--extra-vars").arg(arg);
            Some(file)
        };

        debug!(command = ?cmd, "Running ansible-playbook");

        // Capture stdout/stderr via pipes so we can still kill the child on timeout.
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());

        let timeout_duration = std::time::Duration::from_secs(self.config.timeout);
        let mut child = cmd
            .spawn()
            .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> {
                Box::new(AnsibleError::Execution(format!(
                    "Failed to spawn ansible-playbook: {e}"
                )))
            })?;

        // Take stdout/stderr handles before waiting.
        let stdout_handle = child.stdout.take();
        let stderr_handle = child.stderr.take();

        match tokio::time::timeout(timeout_duration, child.wait()).await {
            Ok(Ok(status)) => {
                // Read captured output after process exits.
                let stdout = if let Some(mut h) = stdout_handle {
                    let mut buf = Vec::new();
                    tokio::io::AsyncReadExt::read_to_end(&mut h, &mut buf)
                        .await
                        .ok();
                    String::from_utf8_lossy(&buf).into_owned()
                } else {
                    String::new()
                };
                let stderr = if let Some(mut h) = stderr_handle {
                    let mut buf = Vec::new();
                    tokio::io::AsyncReadExt::read_to_end(&mut h, &mut buf)
                        .await
                        .ok();
                    String::from_utf8_lossy(&buf).into_owned()
                } else {
                    String::new()
                };
                let combined = format!("{stdout}{stderr}");

                if status.success() {
                    info!("Ansible provisioning completed successfully");
                    Ok(ProvisionResult {
                        status: ProvisionStatus::Success,
                        output: Some(combined),
                    })
                } else {
                    let code = status
                        .code()
                        .map_or_else(|| "unknown".to_string(), |c| c.to_string());
                    warn!(exit_code = %code, "Ansible provisioning failed");
                    Ok(ProvisionResult {
                        status: ProvisionStatus::Failed,
                        output: Some(combined),
                    })
                }
            }
            Ok(Err(e)) => {
                warn!(error = %e, "Failed to execute ansible-playbook");
                Err(Box::new(AnsibleError::Execution(format!(
                    "Failed to execute ansible-playbook: {e}"
                ))))
            }
            Err(_) => {
                // Timeout: kill the child process to prevent orphans.
                warn!(
                    timeout_secs = self.config.timeout,
                    "Ansible provisioning timed out, killing child process"
                );
                if let Err(e) = child.kill().await {
                    warn!(error = %e, "Failed to kill timed-out ansible-playbook process");
                }
                Ok(ProvisionResult {
                    status: ProvisionStatus::Failed,
                    output: Some(format!(
                        "Ansible provisioning timed out after {} seconds",
                        self.config.timeout
                    )),
                })
            }
        }
    }

    fn name(&self) -> &'static str {
        "ansible"
    }
}

// Register with the provisioner registry.
inventory::submit!(ProvisionerMetadata {
    name: "ansible",
    create: |config: &malbox_machinery::provisioner::TomlValue|
        -> Result<Box<dyn Provisioner>, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Box::new(AnsibleProvisioner::new(config)?))
    },
});

#[cfg(test)]
mod tests {
    use super::*;
    use malbox_machinery::machine::MachineEndpoint;
    use malbox_machinery::provisioner::TomlValue;

    fn context(platform: malbox_machinery::Platform, access: ManagementAccess) -> ProvisionContext {
        ProvisionContext {
            endpoint: MachineEndpoint {
                address: "10.0.0.5".parse().unwrap(),
                id: "u1".into(),
                platform,
            },
            config: TomlValue::from(std::collections::BTreeMap::<String, TomlValue>::new()),
            access,
            guest_tls: None,
        }
    }

    fn inventory(ctx: &ProvisionContext, password: Option<&str>) -> serde_json::Value {
        let password = password.map(|p| Password(p.to_owned()));
        let content = inventory_content(ctx, &WinRmConfig::default(), password.as_ref()).unwrap();
        serde_json::from_str(&content).unwrap()
    }

    /// Ansible config table with an existing playbook and the given `winrm` table.
    fn config_value(playbook: &std::path::Path, winrm: Vec<(&str, TomlValue)>) -> TomlValue {
        let winrm: std::collections::BTreeMap<String, TomlValue> =
            winrm.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
        TomlValue::from(std::collections::BTreeMap::from([
            (
                "playbook".to_owned(),
                TomlValue::String(playbook.to_string_lossy().into_owned()),
            ),
            ("winrm".to_owned(), TomlValue::from(winrm)),
        ]))
    }

    #[test]
    fn container_engine_inventory_uses_docker_api_connection() {
        let ctx = context(
            malbox_machinery::Platform::Linux,
            ManagementAccess::ContainerEngine {
                container: "malbox-u1".into(),
                engine_host: "unix:///var/run/docker.sock".into(),
            },
        );
        assert_eq!(
            inventory(&ctx, None),
            serde_json::json!({"malbox": {"hosts": {"malbox-u1": {
                "ansible_connection": "community.docker.docker_api",
                "ansible_docker_docker_host": "unix:///var/run/docker.sock",
            }}}})
        );
    }

    #[test]
    fn linux_network_inventory_is_bare_ip() {
        let ctx = context(
            malbox_machinery::Platform::Linux,
            ManagementAccess::Network { port: 22 },
        );
        assert_eq!(
            inventory(&ctx, None),
            serde_json::json!({"malbox": {"hosts": {"10.0.0.5": {}}}})
        );
    }

    #[test]
    fn windows_inventory_uses_configured_winrm_credentials() {
        let ctx = context(
            malbox_machinery::Platform::Windows,
            ManagementAccess::Network { port: 5986 },
        );
        assert_eq!(
            inventory(&ctx, Some("p@ss word'\"")),
            serde_json::json!({"malbox": {"hosts": {"10.0.0.5": {
                "ansible_connection": "winrm",
                "ansible_winrm_transport": "ntlm",
                "ansible_winrm_server_cert_validation": "ignore",
                "ansible_port": 5986,
                "ansible_user": "Administrator",
                "ansible_password": "p@ss word'\"",
            }}}})
        );
    }

    #[test]
    fn windows_inventory_requires_password() {
        let ctx = context(
            malbox_machinery::Platform::Windows,
            ManagementAccess::Network { port: 5986 },
        );
        let err = inventory_content(&ctx, &WinRmConfig::default(), None).unwrap_err();
        assert!(err.to_string().contains("winrm.password_file"), "{err}");
    }

    #[test]
    fn new_reads_winrm_settings_and_redacts_password() {
        let dir = tempfile::tempdir().unwrap();
        let playbook = dir.path().join("site.yml");
        std::fs::write(&playbook, "").unwrap();
        let password_file = dir.path().join("winrm-password");
        std::fs::write(&password_file, "s3cret-value\n").unwrap();

        let provisioner = AnsibleProvisioner::new(&config_value(
            &playbook,
            vec![
                ("user", TomlValue::String("sandbox".into())),
                (
                    "password_file",
                    TomlValue::String(password_file.to_string_lossy().into_owned()),
                ),
                ("transport", TomlValue::String("basic".into())),
                ("cert_validation", TomlValue::String("validate".into())),
            ],
        ))
        .unwrap();

        assert!(!format!("{provisioner:?}").contains("s3cret-value"));
        let ctx = context(
            malbox_machinery::Platform::Windows,
            ManagementAccess::Network { port: 5986 },
        );
        let content = inventory_content(
            &ctx,
            &provisioner.config.winrm,
            provisioner.winrm_password.as_ref(),
        )
        .unwrap();
        let vars = &serde_json::from_str::<serde_json::Value>(&content).unwrap()["malbox"]["hosts"]
            ["10.0.0.5"];
        assert_eq!(vars["ansible_user"], "sandbox");
        assert_eq!(vars["ansible_password"], "s3cret-value");
        assert_eq!(vars["ansible_winrm_transport"], "basic");
        assert_eq!(vars["ansible_winrm_server_cert_validation"], "validate");
    }

    #[test]
    fn new_rejects_empty_password_file_and_unknown_winrm_fields() {
        let dir = tempfile::tempdir().unwrap();
        let playbook = dir.path().join("site.yml");
        std::fs::write(&playbook, "").unwrap();
        let password_file = dir.path().join("winrm-password");
        std::fs::write(&password_file, "\n").unwrap();

        let empty = AnsibleProvisioner::new(&config_value(
            &playbook,
            vec![(
                "password_file",
                TomlValue::String(password_file.to_string_lossy().into_owned()),
            )],
        ));
        assert!(empty.unwrap_err().to_string().contains("is empty"));

        let unknown = AnsibleProvisioner::new(&config_value(
            &playbook,
            vec![("password", TomlValue::String("inline".into()))],
        ));
        assert!(unknown.is_err());
    }

    #[test]
    fn extra_vars_carry_guest_plugins_and_tls() {
        let dir = tempfile::tempdir().unwrap();
        let playbook = dir.path().join("site.yml");
        std::fs::write(&playbook, "").unwrap();
        let mut plugin = std::collections::BTreeMap::new();
        plugin.insert("binary".to_owned(), TomlValue::String("/p/bin".into()));
        plugin.insert(
            "manifest".to_owned(),
            TomlValue::String("/p/plugin.toml".into()),
        );
        plugin.insert("port".to_owned(), TomlValue::Integer(50051));
        let config = TomlValue::from(std::collections::BTreeMap::from([
            (
                "playbook".to_owned(),
                TomlValue::String(playbook.to_string_lossy().into_owned()),
            ),
            (
                "plugins".to_owned(),
                TomlValue::from(std::collections::BTreeMap::from([(
                    "scanner".to_owned(),
                    TomlValue::from(plugin),
                )])),
            ),
        ]));
        let provisioner = AnsibleProvisioner::new(&config).unwrap();
        let tls = GuestTlsCredentials {
            ca_pem: "CA".into(),
            cert_pem: "CERT".into(),
            key_pem: "SECRET-KEY".into(),
        };
        assert!(!format!("{tls:?}").contains("SECRET-KEY"));

        let vars = extra_vars(&provisioner.config, Some(&tls)).unwrap();
        assert_eq!(vars["guest_plugins"][0]["name"], "scanner");
        assert_eq!(vars["guest_plugins"][0]["port"], 50051);
        assert_eq!(
            vars["guest_tls"],
            serde_json::json!({"ca": "CA", "cert": "CERT", "key": "SECRET-KEY"})
        );
        assert!(
            extra_vars(&provisioner.config, None)
                .unwrap()
                .get("guest_tls")
                .is_none()
        );
    }
}
