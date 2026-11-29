//! Tests that rewriting `[search]` from a manifest keeps user edits.

use malbox_installer::manifest::SearchManifest;
use malbox_installer::steps::config::write_search_section;

fn existing_search(url: &str) -> SearchManifest {
    SearchManifest {
        strategy: "existing".to_string(),
        url: Some(url.to_string()),
        username: None,
        password_file: None,
        ca_cert: None,
        runtime: None,
        engine: None,
        allow_mmap: false,
    }
}

#[test]
fn reconfigure_keeps_search_tuning_and_comments() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("malbox.toml");
    std::fs::write(
        &path,
        "# top comment\n\
         [http]\n\
         port = 8080 # http port\n\
         \n\
         [search]\n\
         backend = \"opensearch\"\n\
         \n\
         [search.postgres]\n\
         facet_window_days = 30\n\
         \n\
         [search.opensearch]\n\
         url = \"http://old:9200\"\n\
         username = \"admin\"\n\
         # custom indices\n\
         index_prefix = \"acme\"\n\
         shards = 3\n\
         replicas = 2\n\
         \n\
         # trailing comment\n\
         [logging]\n\
         level = \"debug\"\n",
    )
    .unwrap();

    write_search_section(&path, &existing_search("https://new:9200")).unwrap();

    let written = std::fs::read_to_string(&path).unwrap();
    for kept in [
        "# top comment",
        "port = 8080 # http port",
        "# custom indices",
        "# trailing comment",
        "level = \"debug\"",
    ] {
        assert!(written.contains(kept), "lost {kept:?} in:\n{written}");
    }
    let parsed: toml::Table = written.parse().unwrap();
    let search = &parsed["search"];
    assert_eq!(search["backend"].as_str(), Some("opensearch"));
    assert_eq!(
        search["postgres"]["facet_window_days"].as_integer(),
        Some(30)
    );
    let os = &search["opensearch"];
    assert_eq!(os["url"].as_str(), Some("https://new:9200"));
    assert!(os.get("username").is_none());
    assert_eq!(os["index_prefix"].as_str(), Some("acme"));
    assert_eq!(os["shards"].as_integer(), Some(3));
    assert_eq!(os["replicas"].as_integer(), Some(2));
}

#[test]
fn search_section_is_added_when_missing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("malbox.toml");
    std::fs::write(&path, "# only http\n[http]\nport = 8080\n").unwrap();

    write_search_section(&path, &existing_search("http://127.0.0.1:9200")).unwrap();

    let written = std::fs::read_to_string(&path).unwrap();
    assert!(written.starts_with("# only http\n[http]\nport = 8080\n"));
    let parsed: toml::Table = written.parse().unwrap();
    assert_eq!(
        parsed["search"]["opensearch"]["index_prefix"].as_str(),
        Some("malbox")
    );
}

#[cfg(unix)]
#[test]
fn rewrite_keeps_file_permissions() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("malbox.toml");
    std::fs::write(&path, "[search]\nbackend = \"postgres\"\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();

    write_search_section(&path, &existing_search("http://127.0.0.1:9200")).unwrap();

    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640);
}
