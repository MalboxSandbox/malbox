//! Guards `PLUGIN_API`: any change to what plugin binaries depend on must bump it.
//!
//! The test renders the plugin-facing surface (wire types, IPC service names,
//! postcard encodings, the gRPC proto, the WASM plugin world, the C ABI, the
//! manifest schema and the report schema) into `plugin_api_surface.snap` and compares it with the
//! committed copy, whose first line records the `PLUGIN_API` it belongs to.
//!
//! - Surface changed, `PLUGIN_API` unchanged: fails. Bump `PLUGIN_API` (minor
//!   for additive changes, major for breaking ones; raise
//!   `PLUGIN_API_MIN_SUPPORTED` when the host drops older plugins), then
//!   regenerate. If plugins genuinely cannot observe the change, regenerate
//!   with `MALBOX_API_NO_BUMP=1` and justify it in review.
//! - Regenerate with `UPDATE_PLUGIN_API_SNAPSHOT=1 cargo test -p malbox-plugin-sdk --test plugin_api_surface`.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use malbox_plugin_core::api::{ApiVersion, PLUGIN_API, info_record};
use malbox_plugin_core::artifact::{ArtifactMeta, ArtifactRelation};
use malbox_plugin_core::event::EventKind;
use malbox_plugin_core::report::{MIN_SUPPORTED_SCHEMA_VERSION, SCHEMA_VERSION};
use malbox_plugin_transport::ipc::encode_artifact_meta;
use malbox_plugin_transport::ipc::headers::{EventHeader, TaskRequestHeader, TaskResponseHeader};
use malbox_plugin_transport::ipc::task_payload::{TaskRequestPayload, encode_task_request};
use quote::ToTokens;
use syn::{Attribute, Fields, Item};

const SNAPSHOT: &str = "tests/plugin_api_surface.snap";

/// Attributes that never affect the wire or ABI.
const IGNORED_ATTRS: [&str; 5] = ["doc", "expect", "allow", "must_use", "inline"];

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crate lives in crates/")
        .to_path_buf()
}

fn strip_attrs(attrs: &mut Vec<Attribute>) {
    attrs.retain(|a| !IGNORED_ATTRS.iter().any(|name| a.path().is_ident(name)));
}

fn strip_fields(fields: &mut Fields) {
    for field in fields.iter_mut() {
        strip_attrs(&mut field.attrs);
    }
}

fn is_cfg_test(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| a.path().is_ident("cfg") && a.to_token_stream().to_string().contains("test"))
}

/// Whether struct definitions in a file are part of the contract.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Structs {
    /// Wire, ABI or schema types.
    Include,
    /// Port and handle wrappers whose fields are implementation details.
    Skip,
}

/// Render the type, constant and FFI declarations of `items`, skipping tests
/// and function bodies (except IPC service-name builders, whose bodies are the
/// contract).
fn collect(label: &str, items: Vec<Item>, structs: Structs, out: &mut Vec<String>) {
    for item in items {
        let rendered = match item {
            Item::Struct(mut s) if structs == Structs::Include => {
                strip_attrs(&mut s.attrs);
                strip_fields(&mut s.fields);
                s.to_token_stream()
            }
            Item::Enum(mut e) => {
                strip_attrs(&mut e.attrs);
                for variant in &mut e.variants {
                    strip_attrs(&mut variant.attrs);
                    strip_fields(&mut variant.fields);
                }
                e.to_token_stream()
            }
            Item::Const(mut c) => {
                if c.ident.to_string().starts_with("PLUGIN_API") {
                    continue;
                }
                strip_attrs(&mut c.attrs);
                c.to_token_stream()
            }
            Item::Static(mut s) => {
                strip_attrs(&mut s.attrs);
                s.to_token_stream()
            }
            Item::Type(mut t) => {
                strip_attrs(&mut t.attrs);
                t.to_token_stream()
            }
            Item::Fn(mut f) if f.sig.ident.to_string().ends_with("service_name") => {
                strip_attrs(&mut f.attrs);
                f.to_token_stream()
            }
            Item::Fn(f) if f.sig.abi.is_some() => {
                let mut sig = f.vis.to_token_stream();
                f.sig.to_tokens(&mut sig);
                sig
            }
            // `enum_with_all! { enum ... }` wraps one enum; read it as written.
            Item::Macro(m) if m.mac.path.is_ident("enum_with_all") => {
                let item = syn::parse2::<Item>(m.mac.tokens)
                    .unwrap_or_else(|e| panic!("parsing enum_with_all! in {label}: {e}"));
                collect(label, vec![item], structs, out);
                continue;
            }
            Item::Mod(m) if !is_cfg_test(&m.attrs) => {
                if let Some((_, items)) = m.content {
                    collect(&format!("{label}::{}", m.ident), items, structs, out);
                }
                continue;
            }
            _ => continue,
        };
        out.push(format!("{label}: {rendered}"));
    }
}

fn rust_items(crate_name: &str, files: &[&str], structs: Structs, out: &mut Vec<String>) {
    for file in files {
        let path = crates_dir().join(crate_name).join(file);
        let source =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
        let parsed =
            syn::parse_file(&source).unwrap_or_else(|e| panic!("parsing {}: {e}", path.display()));
        collect(&format!("{crate_name}/{file}"), parsed.items, structs, out);
    }
}

/// Every `.rs` file directly under `dir` (relative to the crate), sorted.
fn rust_files_in(crate_name: &str, dir: &str) -> Vec<String> {
    let mut files: Vec<String> = fs::read_dir(crates_dir().join(crate_name).join(dir))
        .expect("listing source directory")
        .map(|e| {
            e.expect("directory entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| Path::new(name).extension().is_some_and(|ext| ext == "rs"))
        .map(|name| format!("{dir}/{name}"))
        .collect();
    files.sort();
    files
}

fn proto(out: &mut Vec<String>) {
    let path = crates_dir().join("malbox-plugin-transport/proto/plugin_service.proto");
    let source = fs::read_to_string(&path).expect("reading plugin_service.proto");
    for line in source.lines() {
        let code = line.split("//").next().unwrap_or_default().trim();
        if !code.is_empty() {
            out.push(format!("proto: {code}"));
        }
    }
}

/// The `malbox:plugin` world WASM plugins implement, comments dropped.
fn wit(out: &mut Vec<String>) {
    let path = crates_dir().join("malbox-wasm-sdk/wit/plugin.wit");
    let source = fs::read_to_string(&path).expect("reading plugin.wit");
    for line in source.lines() {
        let code = line.split("//").next().unwrap_or_default().trim();
        if !code.is_empty() {
            out.push(format!("wit: {code}"));
        }
    }
}

fn locked_version(package: &str) -> String {
    let lock = fs::read_to_string(crates_dir().join("../Cargo.lock")).expect("reading Cargo.lock");
    let marker = format!("name = \"{package}\"\nversion = \"");
    let start = lock.find(&marker).expect("package is locked") + marker.len();
    lock[start..]
        .split('"')
        .next()
        .expect("version string")
        .to_owned()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        write!(s, "{b:02x}").expect("writing to a String cannot fail");
        s
    })
}

fn runtime_facts(out: &mut Vec<String>) {
    for (name, size, align) in [
        (
            "TaskRequestHeader",
            size_of::<TaskRequestHeader>(),
            align_of::<TaskRequestHeader>(),
        ),
        (
            "TaskResponseHeader",
            size_of::<TaskResponseHeader>(),
            align_of::<TaskResponseHeader>(),
        ),
        (
            "EventHeader",
            size_of::<EventHeader>(),
            align_of::<EventHeader>(),
        ),
    ] {
        out.push(format!("layout: {name} size={size} align={align}"));
    }

    let payload = TaskRequestPayload {
        sample_path: "/sample".into(),
        config: HashMap::from([("key".to_owned(), "value".to_owned())]),
    };
    let encoded = encode_task_request(&payload).expect("encoding fixture task request");
    out.push(format!("postcard: task_request {}", hex(&encoded)));

    let meta = ArtifactMeta {
        relation: ArtifactRelation::Extracted,
        analyze: true,
        allow_dynamic_recursion: false,
    };
    let encoded = encode_artifact_meta(&meta).expect("encoding fixture artifact meta");
    out.push(format!("postcard: artifact_meta {}", hex(&encoded)));

    let record = info_record::encode(ApiVersion::new(0x0102, 0x0304));
    out.push(format!("record: {}", hex(&record)));

    // iceoryx2's shared-memory layout is version-sensitive: pin it exactly.
    // The serialization crates only change format across minor releases.
    out.push(format!("lock: iceoryx2 {}", locked_version("iceoryx2")));
    for package in ["postcard", "prost"] {
        let version = locked_version(package);
        let major_minor = version
            .rsplit_once('.')
            .map_or(version.as_str(), |(mm, _)| mm);
        out.push(format!("lock: {package} {major_minor}"));
    }
    out.push(format!(
        "report: schema {MIN_SUPPORTED_SCHEMA_VERSION}..={SCHEMA_VERSION}"
    ));
    // `syn` does not expand the macro declaring the event kinds.
    out.push(format!("events: {}", EventKind::NAMES.join(", ")));
}

fn surface() -> String {
    let mut out = Vec::new();
    rust_items(
        "malbox-plugin-transport",
        &[
            "src/lib.rs",
            "src/env.rs",
            "src/session.rs",
            "src/messages/events.rs",
            "src/ipc/headers.rs",
            "src/ipc/task_payload.rs",
            "src/ipc/artifact_meta.rs",
        ],
        Structs::Include,
        &mut out,
    );
    rust_items(
        "malbox-plugin-transport",
        &[
            "src/ipc/events.rs",
            "src/ipc/tasks.rs",
            "src/ipc/notify.rs",
            "src/ipc/daemon_notify.rs",
            "src/ipc/reactor_wakeup.rs",
            "src/ipc/session.rs",
        ],
        Structs::Skip,
        &mut out,
    );
    rust_items(
        "malbox-plugin-core",
        &[
            "src/lib.rs",
            "src/api.rs",
            "src/artifact.rs",
            "src/job_config.rs",
            "src/jobs.rs",
            "src/data.rs",
            "src/manifest/mod.rs",
            "src/manifest/runtime.rs",
            "src/manifest/capabilities.rs",
            "src/manifest/connector.rs",
            "src/report/mod.rs",
            "src/report/indicator_kind.rs",
            "src/report/enrichment.rs",
        ],
        Structs::Include,
        &mut out,
    );
    let cpp_entry_points = rust_files_in("malbox-plugin-sdk-cpp", "src");
    let cpp_entry_points: Vec<&str> = cpp_entry_points.iter().map(String::as_str).collect();
    rust_items(
        "malbox-plugin-sdk-cpp",
        &cpp_entry_points,
        Structs::Skip,
        &mut out,
    );
    let mut cpp_types = rust_files_in("malbox-plugin-sdk-cpp", "src/ffi_types");
    cpp_types.extend(rust_files_in("malbox-plugin-sdk-cpp", "src/ffi_events"));
    let cpp_types: Vec<&str> = cpp_types.iter().map(String::as_str).collect();
    rust_items(
        "malbox-plugin-sdk-cpp",
        &cpp_types,
        Structs::Include,
        &mut out,
    );
    proto(&mut out);
    wit(&mut out);
    runtime_facts(&mut out);
    out.join("\n")
}

fn api_line() -> String {
    format!("plugin_api = {PLUGIN_API}")
}

fn first_difference(old: &str, new: &str) -> String {
    let (mut old_lines, mut new_lines) = (old.lines(), new.lines());
    loop {
        match (old_lines.next(), new_lines.next()) {
            (Some(a), Some(b)) if a == b => {}
            (a, b) => {
                return format!(
                    "  committed: {}\n  current:   {}",
                    a.unwrap_or("<end>"),
                    b.unwrap_or("<end>")
                );
            }
        }
    }
}

#[test]
fn plugin_api_surface_matches_snapshot() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(SNAPSHOT);
    let current = surface();
    let committed = fs::read_to_string(&path).unwrap_or_default();
    let (committed_api, committed_surface) = committed.split_once('\n').unwrap_or(("", ""));
    let surface_changed = committed_surface.trim_end() != current;
    let api_bumped = committed_api != api_line();

    if std::env::var_os("UPDATE_PLUGIN_API_SNAPSHOT").is_some() {
        let acknowledged = std::env::var_os("MALBOX_API_NO_BUMP").is_some();
        assert!(
            committed.is_empty() || !surface_changed || api_bumped || acknowledged,
            "the plugin API surface changed but PLUGIN_API is still {PLUGIN_API}: bump it \
             (crates/malbox-plugin-core/src/api.rs), or set MALBOX_API_NO_BUMP=1 if \
             plugins cannot observe the change\n{}",
            first_difference(committed_surface, &current)
        );
        fs::write(&path, format!("{}\n{current}\n", api_line())).expect("writing snapshot");
        return;
    }

    assert!(
        !committed.is_empty(),
        "missing {SNAPSHOT}; generate it with UPDATE_PLUGIN_API_SNAPSHOT=1"
    );
    assert!(
        !surface_changed || api_bumped,
        "the plugin API surface changed but PLUGIN_API is still {PLUGIN_API}. Bump PLUGIN_API \
         (minor: additive, major: breaking) in crates/malbox-plugin-core/src/api.rs, then \
         regenerate with UPDATE_PLUGIN_API_SNAPSHOT=1. First difference:\n{}",
        first_difference(committed_surface, &current)
    );
    assert!(
        !surface_changed && !api_bumped,
        "PLUGIN_API is {PLUGIN_API} but the snapshot records {committed_api:?}; regenerate it \
         with UPDATE_PLUGIN_API_SNAPSHOT=1 cargo test -p malbox-plugin-sdk --test plugin_api_surface"
    );
}
