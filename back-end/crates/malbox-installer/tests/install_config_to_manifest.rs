//! Tests that install choices are recorded correctly in the initial manifest.

use malbox_installer::Channel;
use malbox_installer::config::{
    DaemonSource, FrontendSource, InstallConfig, ManagedRuntime, PostgresStrategy, SearchStrategy,
    StorageStrategy,
};
use malbox_installer::install::build_initial_manifest;

#[test]
fn install_config_produces_correct_manifest() {
    let config = InstallConfig {
        providers: vec!["libvirt".to_string()],
        provisioners: vec!["ansible".to_string()],
        features: vec![
            "provider-libvirt".to_string(),
            "provisioner-ansible".to_string(),
        ],
        channel: Channel::Nightly,
        daemon: DaemonSource::Prebuilt {
            url: "https://example.com/daemon.tar.gz".to_string(),
        },
        frontend: FrontendSource::Prebuilt {
            url: "https://example.com/frontend.tar.gz".to_string(),
        },
        postgres: PostgresStrategy::Existing {
            url: "postgres://localhost".to_string(),
        },
        systemd: false,
        search: SearchStrategy::Existing {
            url: "https://os.example:9200".to_string(),
            username: Some("admin".to_string()),
            password_file: Some("/secrets/opensearch-password".into()),
            ca_cert: None,
        },
        storage: StorageStrategy::Local,
    };

    let manifest = build_initial_manifest(
        &config,
        "0.1.0",
        "linux-x64",
        "/home/user/.local/bin/malboxd",
        "/home/user/.local/bin/malbox",
        "/home/user/.local/share/malbox/web",
    );

    assert_eq!(manifest.version, "0.1.0");
    assert_eq!(manifest.schema_version, 1);
    assert_eq!(manifest.channel, Channel::Nightly);
    assert_eq!(manifest.daemon.source, "prebuilt");
    assert_eq!(manifest.daemon.providers, vec!["libvirt"]);
    assert_eq!(manifest.daemon.provisioners, vec!["ansible"]);
    assert_eq!(
        manifest.daemon.features,
        vec!["provider-libvirt", "provisioner-ansible"]
    );
    assert_eq!(
        manifest.daemon.path,
        std::path::PathBuf::from("/home/user/.local/bin/malboxd")
    );
    assert_eq!(manifest.frontend.source, "prebuilt");
    assert_eq!(manifest.postgres.strategy, "existing");
    assert_eq!(manifest.postgres.managed_runtime(), None);
    assert!(!manifest.systemd.enabled);
    assert_eq!(manifest.search.strategy, "existing");
    assert_eq!(
        manifest.search.url.as_deref(),
        Some("https://os.example:9200")
    );
    assert_eq!(manifest.search.username.as_deref(), Some("admin"));
    assert_eq!(manifest.storage.backend, "local");
    assert_eq!(
        manifest.cli.path,
        std::path::PathBuf::from("/home/user/.local/bin/malbox")
    );
}

#[test]
fn install_config_compiled_recorded() {
    let config = InstallConfig {
        providers: vec![],
        provisioners: vec![],
        features: vec!["provider-libvirt".to_string()],
        channel: Channel::Stable,
        daemon: DaemonSource::Compile,
        frontend: FrontendSource::Compile,
        postgres: PostgresStrategy::Setup {
            runtime: ManagedRuntime::Container,
        },
        systemd: true,
        search: SearchStrategy::Setup {
            runtime: ManagedRuntime::Native,
        },
        storage: StorageStrategy::S3 {
            bucket: "malbox".to_string(),
            endpoint: Some("http://127.0.0.1:9000".to_string()),
            region: "us-east-1".to_string(),
            access_key_id: None,
            secret_access_key_file: None,
            allow_http: true,
        },
    };

    let manifest = build_initial_manifest(
        &config,
        "0.1.0",
        "linux-x64",
        "/home/user/.local/bin/malboxd",
        "/home/user/.local/bin/malbox",
        "/home/user/.local/share/malbox/web",
    );

    assert_eq!(manifest.channel, Channel::Stable);
    assert_eq!(manifest.daemon.source, "compiled");
    assert_eq!(manifest.daemon.features, vec!["provider-libvirt"]);
    assert_eq!(manifest.frontend.source, "compiled");
    assert_eq!(manifest.postgres.strategy, "setup");
    assert_eq!(
        manifest.postgres.managed_runtime(),
        Some(ManagedRuntime::Container)
    );
    assert!(manifest.postgres.url.starts_with("postgres://"));
    assert!(manifest.postgres.url.ends_with("@localhost:5432"));
    assert!(manifest.systemd.enabled);
    assert_eq!(manifest.search.strategy, "setup");
    assert_eq!(
        manifest.search.managed_runtime(),
        Some(ManagedRuntime::Native)
    );
    assert_eq!(
        manifest.search.url.as_deref(),
        Some("http://127.0.0.1:9200")
    );
    assert_eq!(manifest.storage.backend, "s3");
    assert_eq!(manifest.storage.bucket.as_deref(), Some("malbox"));
    assert!(manifest.storage.allow_http);
}
