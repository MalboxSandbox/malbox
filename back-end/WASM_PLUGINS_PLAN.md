# WASM plugins replace the restricted container runtime

## Context

`research/connectors.md` (revision 3) proposes WebAssembly components for connectors, hosted by an SDK plugin inside a restricted container. This plan does the broader refactor instead: **delete the restricted (rootless-Podman) isolation level for host plugins** and **add WASM plugins as the sandboxed plugin tier, run by wasmtime inside `malboxd`**. A connector is then an ordinary WASM plugin that declares egress and secrets. The plan also adds the scheduler support connectors need: transient errors, continuations (deferred jobs), host-enforced rate limits and a per-plugin key/value store.

End state: a plugin is either **native** (Rust/Python/C++ process over iceoryx2, daemon privileges, unchanged), **wasm** (component, sandboxed, capabilities from its manifest) or **guest** (unchanged).

Paths are relative to `back-end/` unless they start with `../`. Line numbers are hints from the tree of 2026-12-06; reread before editing.

## Settled decisions

| Topic | Decision |
|---|---|
| Engine placement | wasmtime runs inside `malboxd` (no process, no container). |
| Concept | One concept. A WASM plugin lives in `plugins/<name>/` with `plugin.toml` + a `.wasm` component. No `connectors/` directory. |
| Grants | The manifest's `[capabilities]` are granted when the plugin is installed. `[plugins.overrides.<name>] egress` can only narrow. Secret values come from files, never from the manifest. |
| Lost features | Sandboxed Python plugins, OCI-image plugins (`[package]`), cosign verification, `[isolation]`, `[plugins.containers]`, `[plugins.defaults] isolation`. Clean cutover: old keys become unknown-field errors. |
| wasmtime | `wasmtime = "51"`, `wasmtime-wasi = "51"`, sync API on `spawn_blocking`; guest crate `wit-bindgen = "0.64"`. `yara-x` keeps its own wasmtime 48 (no `links` key in either, so both link). |
| Plugin API | `PLUGIN_API` 2.1 → **2.2**; `PLUGIN_API_MIN_SUPPORTED` stays 2.0 (the ipc wire is untouched, existing binaries keep running). |

## Approach

Execution order, chosen so the workspace builds and existing tests pass after each item: Phase 1 → Phase 2 → Phase 6 → steps 3.1–3.2 → Phase 4 → step 3.3 → Phase 5 → Phase 7 → Phase 8 → Phase 9. Reasons: step 3.3 uses the `Grants` type Phase 4 defines; Phase 5 maps to `JobRunError::RetryAfter` from step 6.3; the fixture of step 8.3 depends on the SDK of 8.1, so write 8.1 and 8.3 together with the integration tests of Phases 4 and 5. Phases 1 and 2 are independent of each other; Phase 6 depends on nothing else.

### Phase 1 — Remove the restricted runtime

**1.1 Manager (`crates/malbox-plugin-internal/src/manager*`)**
- Move `strip_terminal_controls` (`manager/container.rs:1006-1028`) into `manager/log_router.rs` as a private fn, with the unit test `sanitize_strips_escapes_and_controls` rewritten to call it directly. Then delete `manager/container.rs` and `manager/egress.rs`.
- `manager.rs`: delete `mod container; mod egress;`, `pub use container::RestrictedSettings`, the `ContainerRuntime`/`RestrictedState`/`ContainerLaunch` imports, `ManagerCore.restricted_settings` and `.restricted`, the `restricted` parameter of `PluginManager::new`, the `RestrictedState` reset block at the top of `reconcile`, the `Launch::Container` arm in `spawn_instance`, `restricted_runtime`, `spawn_container`, and `.env(env::PLUGIN_CHANNEL, "ipc")` in `spawn_process`. Fix the doc comments that mention containers.
- `manager/workload.rs`: delete `Workload::Container` and its arms in `kind()` / `is_alive()`. `kind()` for `Process` returns `"native"`.
- `manager/instance.rs`: in `PluginInstance::execute_task` delete the `staged` block and pass `sample_path` straight through; delete the `Workload::Container` arm in `stop_instance`.
- Delete `StopMode` (only containers honoured `Graceful`): `stop_instance(instance: &mut PluginInstance)`. Callsites: `grep -rn "StopMode" crates/malbox-plugin-internal` (manager.rs, handle.rs, health.rs, instance.rs).
- `manager/error.rs`: delete `ManagerError::RuntimeUnavailable`. `crates/malbox-scheduler/src/runner.rs:~224`: drop it from the acquire match.
- `manager/events.rs`: delete `RPC_EVENT_BUFFER`, the `rpc` field, `subscribe()`; `emit` is `self.ipc.emit(event)`.
- `Cargo.toml`: remove `malbox-container`, `bollard`, `futures`, `uuid`; nix features become `["process", "signal"]`.
- Tests: delete `tests/restricted.rs`, `tests/escape/`; in `tests/common/mod.rs` delete the `RestrictedSettings` import, the dummy settings in `LiveManager::start`, and `start_with`.
- Delete `bin/malbox-restricted-test-plugin/`.

**1.2 Registry (`crates/malbox-plugin-internal/src/registry/`)**
- `types.rs`: delete `Isolation`, `PluginEntry.isolation`, `Launch::Container`, `ContainerLaunch`, `ImageRef`. Add `impl Launch { pub fn kind(&self) -> &'static str }` returning `"native"` for `Process`, `"guest"` for `Guest`.
- `scanner.rs`: delete `container_launch`, `effective_isolation`, `pinned_image`, `container_entry_point`, `granted_egress`, the `isolation` local and log field, and the tests `image_manifest`, `unpinned_image_is_invalid`, `pinned_image_runs_restricted_from_its_pin`, `image_with_privileged_override_conflicts`, `required_restriction_beats_privileged_default`, `restricted_python_accepts_a_dangling_container_interpreter`. `resolve_launch` loses `isolation`, `pins`, `overrides` and calls `process_launch` for every host plugin. `privileged_default_launches_the_binary` drops its `Isolation` assertion.
- `fingerprint` keeps producing the same string for native plugins: `format!("v1|{version}||{datasets}")` (the image slot stays empty so existing cache keys survive).
- `snapshot.rs:146,154` test entry: drop the removed fields.

**1.3 Manifest (`crates/malbox-plugin-manifest`)**
- Rename `src/isolation.rs` → `src/data.rs`; it keeps `DatasetConfig`, `DatasetArchive`, `parse_egress`, `is_dns_name` and the egress test. Delete `IsolationRequest`, `RequiredIsolation`, `PackageConfig`, `SignatureConfig`.
- `manifest.rs`: delete `PluginManifest.isolation` and `.package`; in `validate_host_sections` keep only "`[data]` is only valid for host plugins" and the dataset rules.
- `runtime.rs`: delete `PYTHON_OCI_VENV_DIR` and `PythonConfig::oci_interpreter`. `pins.rs`: delete `Pins.image` (a pins file that still has the key belongs to a `[package]` plugin whose manifest no longer parses).
- `lib.rs`: update the module and re-exports.
- `tests/parse.rs`: delete `parses_restricted_image_manifest`, `oci_interpreter_lives_in_venv_oci`, `rejects_bad_package`, `rejects_bad_egress`, `rejects_zero_isolation_limits`; reduce the host-only-sections test to `[data]`.

**1.4 Operator config (`crates/malbox-config/src/plugins.rs`, `lib.rs`)**
- Delete `IsolationLevel`, `ContainersConfig` (+ impl, Default), `UserMapping`, `PluginsConfig.containers`, `PluginDefaults.isolation`, `PluginOverride.isolation`, the container-limit validation, and the tests `rejects_container_limits_below_minimum`, `socket_uri_falls_back_to_xdg_runtime_dir`; adjust `defaults_are_valid_and_match_plan` and `parses_sections`. Keep `PluginOverride.egress`, `parse_egress`, `is_dns_name` (Phase 3 reuses them).
- `configuration/malbox.toml`: delete the `isolation` default (:157-162), `[plugins.containers]` (:167-177) and the override `isolation` example.

**1.5 SDK and transport**
- `crates/malbox-plugin-sdk`: delete `src/runtime/host_rpc.rs` and `tests/host_rpc.rs`. `Cargo.toml` features: delete `host-rpc`; `host = ["rpc", "malbox-plugin-transport/ipc"]` (same compiled feature set as today). In `src/runtime.rs` regate `run_host`, `log_filter` and their `use` from `host-rpc` to `host`; `run_host` body is `crate::internal::init_tracing(&log_filter(), None); host::HostRuntime::new(plugin, meta)?.run()`; delete both `run_ipc` fns. `src/lib.rs:102-103` gate → `host`. `src/stash.rs`: delete `StashConfig.own_files` and its branch (only `host_rpc` set it to `true`).
- `crates/malbox-plugin-transport/src/env.rs`: delete `PLUGIN_CHANNEL`, `PLUGIN_SOCKET`, `EGRESS_SOCKET`, `EGRESS_FORWARDER_PORT`. For `STASH_DIR`, `STASH_THRESHOLD_BYTES`, `STASH_TTL_SECS`: delete each one that `grep -rn "env::STASH_\|STASH_DIR\b\|STASH_THRESHOLD_BYTES\|STASH_TTL_SECS" crates bin` no longer finds outside `env.rs`. Keep `GrpcClient::from_unix_stream` (rpc channel unit tests and `benches/rpc_unix.rs` use it).

**1.6 Install pipeline (`crates/malbox-plugin-registry`)**
- Rename `src/container_assets.rs` → `src/datasets.rs`. It keeps `prepare(staged: &Path, manifest: &PluginManifest, observer: &dyn ProgressObserver) -> Result<Pins>` (datasets + `write_pins`), `download_dataset`, `install_dataset`, `single_top_dir`, `url_file_name` and their tests. Delete `COSIGN_ENV`, `collect_pins`' image branch, `pin_with_engine`, `pin_image`, `container_python_env`, `build_venv` and their tests.
- `error.rs`: delete `RegistryError::Engine`, `SignatureRequired`, `SignatureInvalid`. `Cargo.toml`: remove `malbox-container`.
- Remove the `containers` parameter/field everywhere: `StageChecks.containers` (`install.rs:73`), `resolve_and_install` (:92), `install_resolved_plugin` (:303), `prepare_staged` (:598), `update_plugin` (`update.rs:188,257`), and the callers `bin/malbox/src/commands/daemon/plugin/install.rs:223`, `update.rs:68,106`.

**1.7 Installer, daemon, HTTP, leftovers**
- `crates/malbox-installer`: delete `src/steps/plugin_runtime.rs`, its `pub mod`, the block at `install.rs:384-391`, the label at `progress.rs:41`, `Step::PluginRuntime` and its `Display` arm; `Step::ORDER: [Step; 6]`. Put `#[serde(alias = "PluginRuntime")]` on `Step::Config` so an install manifest that recorded the removed step resumes at `Systemd`. Replace `tests/manifest.rs::plugin_runtime_step_resumes_between_config_and_systemd` with a test asserting `ORDER.len() == 6` and that the serialized form `PluginRuntime` deserializes to `Step::Config`. Delete `../images/plugin-base/`.
- `crates/malbox-daemon/src/lib.rs:458-465`: drop the `RestrictedSettings` argument.
- `crates/malbox-http/src/http/plugins.rs`: delete `PluginInfo.image`; rename `isolation` → `runtime` in `PluginInfo` (`Option<&'static str>`, `None` for guests) and `HostPluginInfo` (`&'static str`), filled from `e.launch.kind()`.
- `examples/plugins/malbox-container-tools/src/main.rs:204`: replace `ContainersConfig::default().socket_uri()` with `malbox_config::storage::runtime_dir().map(|d| format!("unix://{}/podman/podman.sock", d.display()))`.
- `crates/malbox-container`: delete the public items with no remaining reference (`grep -rn` each across `crates bin examples`): `Engine::remove_by_label`, `Engine::connect`, `Engine::run_to_completion`, `Engine::docker`, `RunSpec`, `RunOutput`. Reword the crate docs that name the restricted plugin runtime.

### Phase 2 — `malbox-report` crate

The WASM guest SDK needs the report types, and `malbox-plugin-sdk` cannot build for `wasm32-wasip2` (unconditional tokio `full`). No report crate exists yet.

- Create `crates/malbox-report` (deps: `serde`, `serde_json`, plus whatever `indicator_kind.rs` imports; `[lints] workspace = true`). Move `crates/malbox-plugin-sdk/src/report.rs` → `src/lib.rs`, `report/builder.rs`, `report/indicator_kind.rs` with their tests.
- Leave behind in the SDK only what depends on SDK types. New `crates/malbox-plugin-sdk/src/report.rs`:
  ```rust
  pub use malbox_report::*;
  pub use malbox_plugin_transport::REPORT_RESULT_NAME;
  /// Turns a report into the `report` plugin result.
  pub trait IntoPluginResult { fn into_plugin_result(self) -> Result<PluginResult>; }
  impl IntoPluginResult for Report { /* PluginResult::json(REPORT_RESULT_NAME, &self) */ }
  ```
  plus the existing test that asserts on `PluginResult::Json` (`report.rs:~819`). `Report::into_plugin_result` stops being inherent.
- Export `IntoPluginResult` from `malbox_plugin_sdk::prelude` and next to the root `pub use report::{…}`.
- Callers: for every Rust file in `grep -rln "into_plugin_result" crates examples` that does not glob-import `malbox_plugin_sdk::prelude::*`, add `use malbox_plugin_sdk::report::IntoPluginResult;`.

### Phase 3 — Manifest, config and registry for WASM plugins

**3.1 Manifest schema** (`crates/malbox-plugin-manifest`)
- `PluginInfo.component: Option<String>` (`#[serde(default)]`): component file inside the plugin directory; its presence makes the plugin a WASM plugin. `PluginManifest::is_wasm(&self) -> bool`.
- `entry_point` and `installed_entry_point` return `plugin_dir.join(component)` when `component` is set.
- New `src/capabilities.rs`, field `PluginManifest.capabilities: Capabilities` (`#[serde(default)]`):
  ```rust
  #[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
  #[serde(deny_unknown_fields, default)]
  pub struct Capabilities {
      pub sample: bool,              // may read the sample bytes
      pub egress: Vec<String>,       // "host:port", HTTPS only
      pub secrets: Vec<String>,      // names, [A-Za-z0-9_]+
      pub rate: Vec<String>,         // "N/unit", unit ∈ s | min | h | day | week
      pub memory_mb: Option<u32>,    // linear-memory request, default 256
  }
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub struct RateLimit { pub count: u32, pub window_secs: u32 }
  pub fn parse_rate(entry: &str) -> Result<RateLimit, String>;   // s=1, min=60, h=3600, day=86400, week=604800; count ≥ 1
  impl Capabilities { pub fn summary(&self) -> String; }         // "egress: a:443, b:443; secrets: k; sample: no; rate: 4/min"
  ```
- Validation added to `validate_manifest`:
  - `component` only on `type = "host"`; excludes `[plugin] binary` and `[runtime.python]`; must pass `runtime::is_relative_inside`.
  - non-default `[capabilities]` without `component` → `"[capabilities] is only valid for WASM plugins ([plugin] component)"`.
  - each `egress` entry through `parse_egress`; secret names non-empty `[A-Za-z0-9_]+`, unique; each `rate` through `parse_rate`, no two entries with the same window; `memory_mb` ≥ 16 when set.
- A WASM plugin must declare `[plugin] api` (the component has no info record, so the existing `PluginApiError::MissingDeclaration` path of `resolve_plugin_api` already enforces it).
- Tests in `tests/parse.rs`: a WASM manifest parses; each rule above rejects.

Reference manifest (used by Phase 8):
```toml
[plugin]
name = "wasm-malwarebazaar"
version = "0.1.0"
type = "host"
api = "2.2"
component = "wasm_malwarebazaar.wasm"

[runtime]
state = "persistent"
execution = "sequential"

[routing]
stage = "static"
accepts = ".*"

[capabilities]
egress = ["mb-api.abuse.ch:443"]
secrets = ["auth_key"]
rate = ["30/min"]
```

**3.2 Operator config** (`crates/malbox-config/src/plugins.rs`)
- `PluginsConfig.wasm: WasmConfig` (`#[serde(default)]`):
  ```rust
  #[serde(deny_unknown_fields, default)]
  pub struct WasmConfig {
      pub memory_mb: u32,                 // cap for [capabilities] memory_mb; default 512, validated ≥ 16
      pub cache_dir: Option<PathBuf>,     // compiled-code cache; None = <paths.cache_dir>/wasm
      pub secrets_dir: Option<PathBuf>,   // None = <paths.config_dir>/secrets
  }
  ```
- `PluginOverride.egress: Option<Vec<String>>`: `None` grants the manifest's list, `Some(list)` grants the intersection (`egress = []` denies all). Keep the entry validation.

**3.3 Registry** (after Phase 4)
- `crates/malbox-plugin-internal/Cargo.toml`: add `malbox-plugin-wasm`.
- `types.rs`: `Launch::Wasm(malbox_plugin_wasm::Grants)` (`Grants` is defined in step 4.2); `Launch::kind()` returns `"wasm"`. Until Phase 5 lands, `spawn_instance` answers this variant with `ManagerError::InvalidState(id, "wasm plugins are not runnable yet")`.
- `scanner.rs`, new `wasm_launch(&self, manifest, component: &Path, overrides) -> Result<(Launch, ApiVersion), ScanError>`, called from `resolve_launch` when `manifest.is_wasm()`:
  - `check_component(path)`: regular file whose first 8 bytes are `00 61 73 6d 0d 00 01 00`; otherwise `"not a WebAssembly component: {path}"` (a core module has `01 00 00 00` there). No exec-bit check.
  - API through the existing `binary_api(manifest, component)`.
  - `egress`: manifest list, intersected with the override list when present, as a sorted `BTreeSet<(String, u16)>`.
  - `memory_mb = min(capabilities.memory_mb.unwrap_or(256), settings.plugins.wasm.memory_mb)`, with a `warn!` when capped.
- `fingerprint(version, component_sha256: Option<&str>, pins)`: the middle slot holds `wasm:<hex sha256 of the component file>` for WASM plugins, empty otherwise. Editing a component therefore invalidates its cached results.
- Scanner tests: a directory with the reference manifest and an 8-byte component header yields `Launch::Wasm` with the manifest's egress; an override `egress = []` yields an empty set; a core-module header is `ScanError::Invalid`; two different component files give different fingerprints.

### Phase 4 — WASM host crate `crates/malbox-plugin-wasm`

New crate; nothing equivalent exists. It must not depend on `malbox-plugin-internal`.

Dependencies: `wasmtime = { version = "51", default-features = false, features = ["component-model", "cranelift", "runtime", "cache", "parallel-compilation", "anyhow"] }`, `wasmtime-wasi = "51"`, `reqwest` (workspace), `tokio`, `async-trait`, `serde_json`, `thiserror`, `tracing`, `malbox-plugin-transport` (default features), `malbox-plugin-manifest` (for `RateLimit`).

**4.1 Interface.** The WIT file lives in the guest SDK crate so authors can vendor it: `crates/malbox-wasm-sdk/wit/plugin.wit` (created here, the rest of that crate in Phase 8).
```wit
package malbox:plugin@1.0.0;

interface types {
  record artifact { sha256: string, kind: string, name: string, depth: u32, size: u64 }
  record job {
    task-id: s32,
    job-id: s64,
    artifact: artifact,
    /// JSON object: manifest parameters overlaid with the submission's.
    params: string,
    /// JSON array of report indicators; "[]" unless routing.uses_indicators.
    indicators: string,
    /// State this job returned in its previous `deferred` outcome.
    state: option<string>,
  }
  record deferral { state: string, after-secs: u32 }
  variant outcome {
    /// A report as JSON (malbox report schema).
    report(string),
    /// Nothing to report.
    nothing,
    /// Run this job again after `after-secs`, passing `state` back.
    deferred(deferral),
  }
  variant failure {
    /// Retry later: seconds to wait (0 = scheduler default).
    transient(u32),
    failed(string),
  }
}

interface host {
  enum log-level { debug, info, warn, error }
  log: func(level: log-level, message: string);
  progress: func(fraction: f64, message: string);

  /// Up to `len` bytes of the sample at `offset`; empty at end of file.
  sample-read: func(offset: u64, len: u32) -> result<list<u8>, string>;

  enum relation { extracted, dropped, unpacked, memdump, downloaded, pcap, output }
  emit-artifact: func(name: string, data: list<u8>, relation: relation, analyze: bool) -> result<_, string>;
  /// Ask the scheduler to drop the artifact from further analysis.
  drop-artifact: func();

  record header { name: string, value: string }
  record request { method: string, url: string, headers: list<header>, body: option<list<u8>> }
  record response { status: u16, headers: list<header>, body: list<u8> }
  variant http-error { denied(string), network(string), quota(u32) }
  http: func(req: request) -> result<response, http-error>;

  kv-get: func(key: string) -> option<list<u8>>;
  kv-put: func(key: string, value: list<u8>, ttl-secs: option<u32>) -> result<_, string>;
}

world plugin {
  import host;
  use types.{job, outcome, failure};
  export run: func(job: job) -> result<outcome, failure>;
}
```

**4.2 Public API** (`src/lib.rs` re-exports):
```rust
pub struct WasmSettings {
    pub cache_dir: PathBuf,
    pub secrets_dir: PathBuf,
    pub store: Arc<dyn HostStore>,
    /// Tests only: requests for a granted host go to this base URL instead (plain http allowed). Empty in the daemon.
    pub redirect: BTreeMap<String, String>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grants {
    pub component: PathBuf,
    pub sample: bool,
    pub egress: BTreeSet<(String, u16)>,
    pub secrets: Vec<String>,
    pub rate: Vec<RateLimit>,
    pub memory_mb: u32,
}
#[derive(Clone)] pub struct Runtime { /* Arc<inner> */ }
impl Runtime {
    pub fn new(settings: WasmSettings) -> Result<Self, WasmError>;
    /// Compiles (or loads cached code for) the component and checks it against the world.
    pub async fn load(&self, plugin: &str, grants: Grants) -> Result<Component, WasmError>;
}
#[derive(Clone)] pub struct Component { /* Arc<inner> */ }
impl Component { pub async fn run(&self, req: RunRequest) -> Result<Vec<Output>, RunError>; }

pub struct RunRequest {
    pub task_id: i32,
    pub sample_path: PathBuf,
    pub config: HashMap<String, String>,
    pub timeout: Duration,
    pub progress: Option<Arc<dyn Fn(f64, String) + Send + Sync>>,
    pub limits: OutputLimits,
}
pub struct OutputLimits { pub max_output_bytes: u64, pub max_task_bytes: u64, pub max_outputs: usize }
pub struct Output { pub name: String, pub data: Vec<u8>, pub json: bool, pub artifact: Option<ArtifactMeta> }

#[non_exhaustive] pub enum WasmError { Engine(String), InvalidComponent(String) }
#[non_exhaustive] pub enum RunError { Timeout, Transient { after: Duration }, Failed(String), Violation(String) }

#[async_trait] pub trait HostStore: Send + Sync {
    async fn kv_get(&self, plugin: &str, key: &str) -> Result<Option<Vec<u8>>, String>;
    /// `Ok(false)` when the plugin's key quota is full.
    async fn kv_put(&self, plugin: &str, key: &str, value: &[u8], ttl: Option<Duration>) -> Result<bool, String>;
    /// `Ok(None)`: one request counted against every limit. `Ok(Some(secs))`: denied, retry after `secs`.
    async fn rate_acquire(&self, plugin: &str, limits: &[RateLimit]) -> Result<Option<u32>, String>;
}
pub struct MemoryStore;   // in-process HostStore for tests, same semantics
```

**4.3 Engine and loading** (`src/runtime.rs`)
- `Config`: `epoch_interruption(true)`; `cache(Some(Cache::new(cfg)?))` with `CacheConfig::new()` + `with_directory(cache_dir)` (wasmtime's cache keys on component bytes, compiler settings and wasmtime version; it covers components: `wasmtime/src/compile/runtime.rs:124-139`). Failure → `WasmError::Engine`.
- Linker: `wasmtime_wasi::p2::add_to_linker_sync(&mut linker)?` then `bindings::malbox::plugin::host::add_to_linker::<State, HasSelf<State>>(&mut linker, |s| s)?`. Bindings: `wasmtime::component::bindgen!({ path: "../malbox-wasm-sdk/wit", world: "plugin" })` inside `mod bindings`.
- One thread named `malbox-wasm-epoch` calls `engine.increment_epoch()` every 100 ms until the last `Runtime` clone drops (stop flag in `Drop`).
- One shared `reqwest::Client`: `redirect(Policy::none())`, `timeout(30 s)`, `user_agent("malbox/<CARGO_PKG_VERSION>")`. Redirects are returned to the guest; following one is another `http` call and so another egress check.
- `load`: on `spawn_blocking`, `Component::from_file(&engine, &grants.component)` then `bindings::PluginPre::new(linker.instantiate_pre(&component)?)`. Any error → `WasmError::InvalidComponent(format!("{e:#}"))`; this is the world-conformance check.

**4.4 Running a job** (`src/component.rs`, `src/host.rs`)
- `run` executes on `tokio::task::spawn_blocking`, capturing `tokio::runtime::Handle::current()` for the async host calls (`handle.block_on`). A drop guard on the async side sets an `Arc<AtomicBool>` cancel flag, so a dropped `run` future stops the guest within one epoch tick.
- Per run, a fresh `Store<State>` (no guest state survives a job):
  - `WasiCtx::builder().allow_tcp(false).allow_udp(false).allow_ip_name_lookup(false).build()`; no preopens, no environment, no inherited stdio.
  - `StoreLimitsBuilder::new().memory_size(memory_mb << 20).instances(64).trap_on_grow_failure(true).build()` via `store.limiter`.
  - `store.set_epoch_deadline(1)` and `store.epoch_deadline_callback`: returns `UpdateDeadline::Interrupt` when the cancel flag is set or `Instant::now() >= start + timeout`, else `UpdateDeadline::Continue(1)`.
  - Secrets: for each name in `grants.secrets`, read `<secrets_dir>/<plugin>/<name>`, trim trailing whitespace; a missing file leaves the secret unset. Read at every run, so rotation needs no restart.
- `job` record from `req.config` using the `malbox_plugin_transport::job_config` keys: `JOB_ID` → `job-id` (0 if absent), `ARTIFACT_SHA256`, `ARTIFACT_TYPE` → `kind`, `ARTIFACT_NAME`, `ARTIFACT_DEPTH`, `PARAMS` (default `"{}"`), `INDICATORS` (default `"[]"`), `CONTINUATION` (step 6.1) → `state`; `size` = length of `sample_path`.
- Host imports:

  | Import | Behaviour |
  |---|---|
  | `log` | Redact secret values, strip control characters, cut at 4096 chars, emit a `tracing` event at the mapped level with target `malbox::plugin::wasm` and fields `plugin`, `task_id`. At most 1000 lines per run, then one `warn!` and silence. |
  | `progress` | Forward to `req.progress`; message cut at 1024 bytes. |
  | `sample-read` | Without `grants.sample`: `Err("sample access not granted: set [capabilities] sample = true")`. Otherwise `read_at` on a file opened once per run; `len` clamped to 8 MiB. |
  | `emit-artifact` | `Err` when the count would exceed `max_outputs`, the data exceeds `max_output_bytes`, the run total exceeds `max_task_bytes`, or `analyze` is true and the analysed count would exceed `config[MAX_ARTIFACTS]`. Otherwise stores an `Output` with `ArtifactMeta { relation, analyze, allow_dynamic_recursion: false }`. |
  | `drop-artifact` | Stores one `Output { name: DROP_RESULT_NAME, data: b"{}", json: true, artifact: None }`. |
  | `http` | See 4.5. |
  | `kv-get` / `kv-put` | Key ≤ 256 bytes, value ≤ 1 MiB (`Err` otherwise). `kv-get` maps a store error to `None` with a `warn!`; `kv-put` maps `Ok(false)` to `Err("key/value store full")`. |
- Result mapping:

  | Guest result | `run` returns |
  |---|---|
  | `ok(report(json))` | emitted outputs + `Output { name: REPORT_RESULT_NAME, json: true }`; larger than `max_output_bytes` → `RunError::Violation`. The report is validated where every plugin's is, in `malbox-scheduler/src/ingest.rs`. |
  | `ok(nothing)` | emitted outputs only |
  | `ok(deferred { state, after-secs })` | exactly one `Output { name: DEFER_RESULT_NAME, json: true, data: {"state": <string>, "after_secs": <n>} }`, other outputs of the run discarded; `after_secs` clamped to `1..=86400`; state over 64 KiB → `RunError::Failed("deferred state larger than 64 KiB")` |
  | `err(transient(s))` | `RunError::Transient { after: s seconds }` |
  | `err(failed(msg))` | `RunError::Failed(redacted msg)` |
  | trap `wasmtime::Trap::Interrupt` (downcast) | `RunError::Timeout` |
  | any other trap or instantiation error | `RunError::Failed("component trapped: {e:#}")` |

**4.5 `http`** (`src/http.rs`; the checks are pure functions with unit tests)
1. Empty `grants.egress` → `denied("no egress granted")`.
2. Parse with `reqwest::Url`. Scheme must be `https` → else `denied("only https is allowed")`. `(lowercased host, port_or_known_default)` must be in `grants.egress` → else `denied("egress denied: {host}:{port}")`.
3. If `grants.rate` is non-empty: `store.rate_acquire`; `Some(secs)` → `quota(secs)`; store error → `network("rate limit store: …")`. The host never sleeps on a quota.
4. Replace `{secret.NAME}` in the URL and in header values with the secret's value. A `{secret.` reference left afterwards → `denied("secret NAME is not set (expected file <path>)")`. Bodies are never substituted.
5. If `settings.redirect` has the host, swap the origin for that base URL (tests).
6. Send with the shared client, timeout `min(30 s, remaining job time)`. Read the body in chunks, more than 16 MiB → `network("response larger than 16 MiB")`.
7. Replace every secret value of length ≥ 4 with `[secret]` in response header values, the body bytes and any error text.
8. Transport errors → `network(redacted message)`.

Bounded scope: `expose = true` secrets (HMAC signing in the guest), the ATT&CK name fill, per-task upload vetoes, indicator/task-final/fetch triggers and `wasi:http` are not part of this plan.

### Phase 5 — Manager runs WASM plugins

- `PluginManager::new(registry, ipc, health_check_interval, token, log_dir, guest_tls, wasm: malbox_plugin_wasm::Runtime)`; `ManagerCore.wasm`. Callers: `malbox-daemon/src/lib.rs::init_plugin_manager` (in this phase it builds the `Runtime` with `Arc::new(MemoryStore)`; step 7.3 swaps in the database store) and `tests/common/mod.rs` (`Runtime::new` with a temp `cache_dir`/`secrets_dir`, `Arc::new(MemoryStore)`, empty `redirect`).
- `workload.rs`: `Workload::Wasm` (`kind()` = `"wasm"`, `is_alive()` = `true`) and `Channel::Wasm(malbox_plugin_wasm::Component)` (`check_responsive()` = `true`, `control_client()` = `None`, `Debug` label `"wasm"`). `stop_instance` does nothing for `Workload::Wasm`.
- `manager.rs::spawn_instance`: `Launch::Wasm(grants) => self.wasm.load(entry.id.as_str(), grants.clone())` → `PluginInstance::new(entry, Workload::Wasm, Channel::Wasm(component))`; `WasmError` → new `ManagerError::InvalidComponent(PluginId, String)` (`"plugin '{0}' has an invalid WebAssembly component: {1}"`). Pools, recycle and reload-by-`Arc::ptr_eq` apply unchanged, so `[runtime] execution`/`instances_max` bound a WASM plugin's concurrency.
- `channel.rs::execute_task`, `Self::Wasm(component)` arm: build `RunRequest` (`limits` from `limits.max_output_bytes/max_task_bytes/max_outputs`; `progress` wraps `observers.progress` into `TaskProgress { progress, message }`), then map:
  - `Output` → `PluginOutput { result_name, data, format: Json | Bytes, artifact }`, with `sanitize_name` (`limits.rs:41`) applied to artifact names only;
  - `RunError::Timeout` → `ManagerError::Timeout`; `Transient { after }` → new `ManagerError::Transient(PluginId, Duration)` (`"plugin '{0}' asked to be retried in {1:?}"`); `Failed(m)` → `ManagerError::Reported`; `Violation(m)` → `ManagerError::ProtocolViolation`.
- `crates/malbox-scheduler/src/runner.rs`: acquire match treats `ManagerError::InvalidComponent` as `Nonrecoverable`; execute match adds `Some(Err(ManagerError::Transient(_, after)))` → `handle.release()`, `Err(JobRunError::RetryAfter { after, message })` (step 6.3).
- `crates/malbox-http/src/http/plugins.rs`: `PluginInfo.capabilities: Option<CapabilitiesInfo { egress: Vec<String>, secrets: Vec<String>, sample: bool, rate: Vec<String>, memory_mb: u32 }>`, `Some` for `Launch::Wasm` (egress from the granted set as `host:port`).

### Phase 6 — Scheduler: transient errors and continuations

**6.1 Constants** (`crates/malbox-plugin-transport`): `pub const DEFER_RESULT_NAME: &str = "malbox.defer";` in `src/lib.rs` next to `DROP_RESULT_NAME`; `pub const CONTINUATION: &str = "malbox.continuation";` in `src/job_config.rs`.

**6.2 Database** — new `crates/malbox-database/migrations/12_wasm_plugins.sql` (`sqlx::migrate!()` embeds the directory):
```sql
alter table jobs add column continuation text;

create table plugin_kv (
    plugin     text not null,
    key        text not null,
    value      bytea not null,
    expires_on timestamptz,
    primary key (plugin, key)
);

create table plugin_rate_windows (
    plugin       text not null,
    window_secs  integer not null,
    window_start timestamptz not null,
    used         integer not null,
    primary key (plugin, window_secs)
);
```
`repositories/jobs.rs`:
- `Job.continuation: Option<String>`; add `continuation` to `JOB_COLUMNS`.
- `pub async fn defer_job(conn, id: i64, continuation: &str, not_before: OffsetDateTime) -> Result<()>`: `update jobs set state = 'ready', attempts = greatest(attempts - 1, 0), continuation = $2, not_before = $3, started_on = null, error_class = null, error_message = null where id = $1`.
- `pub async fn schedule_wait(conn, id: i64, error_message: &str, not_before: OffsetDateTime) -> Result<()>`: same, but keeps `continuation` and sets `error_class = 'recoverable'::job_error_class, error_message = $2`.
- `reset_job_for_rerun` and `reset_job_for_rescan` also set `continuation = null`.

Both new functions give the claim's attempt back (`claim_host_job` increments `attempts`): waiting is not failing. The existing artifact deadline (`max_artifact_time_secs`) and task deadline bound the total wait by cancelling the job (`actor.rs::tick`).

**6.3 Scheduler** (`crates/malbox-scheduler/src`)
- `jobctx.rs::build_job_config_with`: insert `job_config::CONTINUATION` when `job.continuation` is `Some`. A retry after a transient error therefore receives the same state.
- `runner.rs`: `JobRunError::RetryAfter { after: Duration, message: String }` (`#[error("{message}")]`). `executor/mod.rs::class_of` maps it to `ErrorClass::Recoverable`.
- `executor/mod.rs::handle_error`: first branch for `RetryAfter`: `not_before = now + max(after, retry_backoff_secs)`; `jobs::schedule_wait`; publish `LiveEvent::job_state(job, "ready", Some("recoverable"))`; return `Ok(None)`. It ignores `max_attempts`.
- `executor/host.rs::execute`, right after `runner.run` returns `Ok(outputs)`: look for an output with `artifact.is_none() && format == Json && result_name == DEFER_RESULT_NAME`.
  - Found and parses as `{"state": String, "after_secs": u64}`: call new `executor::defer(shared, &job, state, after)` = `jobs::defer_job` with `not_before = now + after_secs`, publish `LiveEvent::job_state(job, "ready", None)`, send `Command::JobRetrying(task_id, job_id)`; skip `finish_job`.
  - Found but malformed: `finish_job` with `Err(JobRunError::Nonrecoverable("invalid deferral"))`.
- Tests in `crates/malbox-scheduler/tests/orchestration.rs`, following its fake `HostJobRunner` pattern:
  - runner returns a defer output with state `{"n":1}` then a report → after run 1 the job row is `ready`, `attempts == 0`, `continuation == "{\"n\":1}"`, `not_before` in the future; run 2's `req.config["malbox.continuation"]` equals that state; the job ends `completed`.
  - runner returns `RetryAfter { after: 0 }` five times then a report with `max_attempts = 3` → the job ends `completed`.

### Phase 7 — Key/value store and rate limits

**7.1** `crates/malbox-database/src/repositories/plugin_store.rs` (error handling as in `result_cache.rs`, with a `PluginStoreError` in `error.rs`):
- `kv_get(pool, plugin, key) -> Result<Option<Vec<u8>>>`: row with `expires_on is null or expires_on > now()`.
- `kv_put(pool, plugin, key, value, expires_on: Option<OffsetDateTime>, max_keys: i64) -> Result<bool>`: in one transaction delete the plugin's expired rows; if the key is new and the plugin has `max_keys` rows return `false`; else upsert and return `true`.
- `rate_acquire(pool, plugin, limits: &[(i32, i32)] /* (count, window_secs) */) -> Result<Option<i64>>`: one transaction; per limit, upsert the row resetting `window_start = now(), used = 0` when `window_start + window_secs` has passed, `returning used` and the seconds until the window ends (the upsert locks the row). If any `used >= count`: roll back and return `Some(max remaining over the exhausted limits, at least 1)`. Otherwise `update … set used = used + 1` for those rows, commit, return `None`.
- Tests in `crates/malbox-database/tests/`: `2/min` grants twice then returns `Some(1..=60)`; with `["2/min", "3/day"]` the fourth request in a fresh minute is denied by the day window; `kv_put` with an expired TTL is not returned by `kv_get`.

**7.2** `crates/malbox-daemon/src/wasm_store.rs`: `pub(crate) struct DbHostStore { db: PgPool }` implementing `malbox_plugin_wasm::HostStore` over 7.1 with `max_keys = 10_000`.

**7.3** `crates/malbox-daemon/src/lib.rs::init_plugin_manager`: takes `db: &PgPool`, returns `error::Result<Arc<PluginManager>>`; builds `Runtime::new(WasmSettings { cache_dir: config.plugins.wasm.cache_dir or config.paths.cache_dir.join("wasm"), secrets_dir: config.plugins.wasm.secrets_dir or config.paths.config_dir.join("secrets"), store: Arc::new(DbHostStore { db }), redirect: empty })`, mapping `WasmError` to `DaemonError::Internal`. Update the call at `lib.rs:78`.

### Phase 8 — Guest SDK and example plugins

**8.1 `crates/malbox-wasm-sdk`** (workspace member; deps `wit-bindgen = "0.64"`, `malbox-report`, `serde`, `serde_json`):
- `pub mod bindings { wit_bindgen::generate!({ path: "wit", world: "plugin", pub_export_macro: true, export_macro_name: "export_plugin", default_bindings_module: "malbox_wasm_sdk::bindings" }); }`, `pub use wit_bindgen;`.
- Re-exports: `Job`, `Artifact`, `Outcome`, `Deferral`, `Failure`, `bindings::Guest as Plugin`, `malbox_report as report`.
- Helpers (thin wrappers, no new behaviour):
  - `Outcome::from_report(&report::Report) -> Result<Outcome, Failure>` (serializes; error → `Failure::Failed`), `Outcome::later(state: &impl Serialize, after_secs: u32)`.
  - `impl Job { fn params<T: DeserializeOwned>(&self) -> Result<T, Failure>; fn state<T: DeserializeOwned>(&self) -> Result<Option<T>, Failure>; fn indicators(&self) -> Result<Vec<report::Indicator>, Failure>; }`
  - `sample::read_all() -> Result<Vec<u8>, Failure>` (4 MiB chunks), `log::{debug, info, warn, error}`, `kv::{get, put}`, `artifact::{emit, drop_current}`.
  - `http::Request::{get, post}(url)` with `.header`, `.body`, `.form(&[(k, v)])`, `.json(&impl Serialize)`, `.send() -> Result<Response, Failure>` (maps `quota(s)` → `Failure::Transient(s)`, `network` → `Failure::Transient(0)`, `denied` → `Failure::Failed`); `Response::{status, json::<T>(), text(), raise_for_status()}` where `raise_for_status` maps 429 and 5xx to `Failure::Transient(Retry-After or 60)` and other 4xx to `Failure::Failed`.

**8.2 Examples**, each a `cdylib` crate with `plugin.toml`, added to the root `Cargo.toml` `exclude` list like the existing examples; built with `cargo build --release --target wasm32-wasip2` and the `.wasm` copied next to `plugin.toml`:
- `examples/plugins/wasm-entropy`: `[capabilities] sample = true`, stage `static`. Reads the sample, computes Shannon entropy, returns a report with one key/value section (`size`, `entropy`) and no verdict.
- `examples/plugins/wasm-malwarebazaar`: the reference manifest of step 3.1. `POST https://mb-api.abuse.ch/api/v1/` with header `Auth-Key: {secret.auth_key}` and form `query=get_info&hash=<sha256>`; `raise_for_status`; `query_status == "hash_not_found"` → `Outcome::Nothing`; otherwise a report with classification `malicious`, confidence `low`, the family as label and `attribution.family` indicator, and a key/value section (`signature`, `file_name`, `file_type`, `first_seen`, `reporter`).

**8.3 Test fixture** `crates/malbox-plugin-wasm/tests/fixtures/probe` (root `exclude`; uses the SDK): `run` dispatches on `params.mode`: `report`, `nothing`, `defer` (returns state `{"n": previous + 1}` until `n == 2`, then a report), `transient`, `fail`, `loop`, `alloc` (1 MiB per step forever), `sample`, `emit`, `drop`, `http` (GET `params.url` with header `X-Key: {secret.key}`, returns status and body in the report summary), `kv` (put then get), `tcp` (`TcpStream::connect("1.1.1.1:443")`), `fs` (`read_to_string("/etc/passwd")`), `env` (count of env vars); the last three put the observed error text in the report summary.

### Phase 9 — Install surface, API version, snapshot

- `crates/malbox-plugin-registry/src/source.rs::install_from_local`: when `manifest.is_wasm()`, skip build-system detection and take `copy_prebuilt_local` (step detail `"prebuilt component"`); a missing component fails in the existing manifest/API verification.
- `install.rs::prepare_staged`: when `manifest.capabilities != Capabilities::default()`, report `observer.step_started("Granting capabilities")` / `step_completed("Granting capabilities", &manifest.capabilities.summary())`. No prompt: installing is the consent.
- `bin/malbox/src/commands/daemon/plugin/info.rs`: for an installed WASM plugin print `  Capabilities:  <summary>` after the `Type` line.
- `crates/malbox-plugin-transport/src/api.rs`: `PLUGIN_API = ApiVersion::new(2, 2)`.
- `crates/malbox-plugin-sdk/tests/plugin_api_surface.rs`: manifest file list (`:264`) becomes `["src/manifest.rs", "src/runtime.rs", "src/data.rs", "src/capabilities.rs"]`; render `malbox-wasm-sdk/wit/plugin.wit` into the surface the way `plugin_service.proto` is at `:150`. Regenerate: `UPDATE_PLUGIN_API_SNAPSHOT=1 cargo test -p malbox-plugin-sdk --test plugin_api_surface`.

## Critical files & anchors

| File | Region | Why |
|---|---|---|
| `crates/malbox-plugin-internal/src/manager.rs` | `spawn_instance` (:491), `ManagerCore` (:69) | The single dispatch on `Launch`; where the container arm goes and the WASM arm arrives. |
| `crates/malbox-plugin-internal/src/manager/channel.rs` | `Channel::execute_task` (:37) | Maps a WASM run to `Vec<PluginOutput>` / `ManagerError`; the scheduler sees nothing else. |
| `crates/malbox-plugin-internal/src/registry/scanner.rs` | `scan_one` (:100), `resolve_launch` (:160), `fingerprint` (:406) | Manifest → `Launch::Wasm(Grants)`; the fingerprint string must stay byte-identical for native plugins. |
| `crates/malbox-scheduler/src/executor/mod.rs` + `executor/host.rs` | `handle_error` (:265), `execute` (:102) | Retry accounting and the deferral intercept before `finish_job`. |
| `crates/malbox-wasm-sdk/wit/plugin.wit` | whole file | The contract shared by host bindings, guest SDK, fixture and examples. |

## Verification

Prerequisites: `rustup target add wasm32-wasip2`; database-backed tests need the same Postgres setup the existing `malbox-scheduler` and `malbox-database` tests use. Run from `back-end/`.

1. After Phase 1: `cargo check --workspace --all-targets` and `cargo test -p malbox-config -p malbox-plugin-manifest -p malbox-plugin-internal -p malbox-installer -p malbox-plugin-registry`. Then `grep -rnE "RestrictedSettings|IsolationLevel|ContainersConfig|host-rpc|host_rpc|EGRESS_SOCKET|PYTHON_OCI_VENV_DIR|RuntimeUnavailable" crates bin examples configuration` prints nothing.
2. After Phase 2: `cargo test -p malbox-report -p malbox-plugin-sdk` and `cargo check -p malbox-report --target wasm32-wasip2`.
3. Phases 3, 6, 7: the tests named in steps 3.1, 3.3, 6.3 and 7.1 pass.
4. Phase 4 unit tests (always run), `cargo test -p malbox-plugin-wasm`:
   - egress `{("api.example", 443)}`: `https://api.example/x` passes; `http://api.example/x` → `only https is allowed`; `https://other.example/` → `egress denied: other.example:443`; `https://api.example:8443/` → denied.
   - secrets `{key: "s3cr3t-value"}`: header `Bearer {secret.key}` → `Bearer s3cr3t-value`; `{secret.missing}` → `denied`; a body containing `{secret.key}` is sent unchanged; a response body containing `s3cr3t-value` comes back as `[secret]`.
5. Phase 4/5 integration tests, `MALBOX_TEST_WASM=1 cargo test -p malbox-plugin-wasm -p malbox-plugin-internal` (skipped without the variable, as `MALBOX_TEST_PODMAN` gated the deleted suite). The test builds the probe once with `cargo build --release --target wasm32-wasip2 --manifest-path crates/malbox-plugin-wasm/tests/fixtures/probe/Cargo.toml` (pattern: `build_test_plugin` in the deleted `tests/restricted.rs:63`). HTTP cases use a local plain-HTTP listener through `WasmSettings.redirect`. Expected per `params.mode`:

   | Mode | Expected |
   |---|---|
   | `report` | one output named `report`, valid `malbox_report::Report` JSON |
   | `nothing` | no outputs |
   | `defer` | one output `malbox.defer` with `{"state":"{\"n\":1}","after_secs":…}`; rerun with that state → `n == 2`; third run → `report` |
   | `transient` | `RunError::Transient` |
   | `fail` | `RunError::Failed` |
   | `loop`, timeout 1 s | `RunError::Timeout` within 1.5 s |
   | `alloc`, `memory_mb = 64` | `RunError::Failed` containing `trapped`; the test process stays up |
   | `sample` without / with the grant | summary carries `sample access not granted` / the sample's length |
   | `emit` | an output with `ArtifactMeta { relation: Extracted, analyze: true, .. }` |
   | `http`, granted host | the listener receives `X-Key: <secret value>`; the report summary shows status 200 and never the secret value |
   | `http`, ungranted host | summary carries `egress denied` |
   | `http` × 3 with `rate = ["2/min"]` | third call → `RunError::Transient` |
   | `kv` | the value read equals the value written, also from a second run |
   | `tcp`, `fs`, `env` | permission denied / no such file / 0 variables |

   Manager test in `crates/malbox-plugin-internal/tests/wasm.rs`: a plugin directory with the probe is acquired and executed through `PluginManager`; replacing the component file and calling `reconcile()` makes the next run use the new component; a truncated component gives `ManagerError::InvalidComponent`.
6. End to end, daemon running with `plugins.watch = true`: build `examples/plugins/wasm-entropy`, copy its directory (`plugin.toml` + `.wasm`) into the plugins directory. Expected without a restart: log line `Plugin registered` for `wasm-entropy`; `GET /v1/plugins` lists it with `"runtime":"wasm"` and `capabilities.sample == true`; submitting any sample yields a `wasm-entropy` entry in `GET /v1/tasks/{id}/report` with the `entropy` pair.
7. Connector end to end: install `examples/plugins/wasm-malwarebazaar`; without `<config_dir>/secrets/wasm-malwarebazaar/auth_key` its job fails with `secret auth_key is not set`; after writing the file (no restart) a rescan of a known MalwareBazaar hash produces its report, and an unknown hash completes with no report.
8. Final: `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and the snapshot test of Phase 9 passes with first line `plugin_api = 2.2`.

## Assumptions & contingencies

- **Clean cutover for operators.** A `malbox.toml` that still has `[plugins.containers]`, `isolation` keys, or a `plugin.toml` with `[isolation]`/`[package]`, fails to load with an unknown-field error. No compatibility parsing.
- **Waits do not consume attempts.** Deferrals and transient retries are bounded only by the artifact and task deadlines (defaults 1800 s / 7200 s); operators raise `max_artifact_time_secs` for long remote analyses.
- **Sample plus egress is the manifest's declaration alone.** A plugin with both can upload samples; nothing vetoes it per task in this plan.
- **Fixed rate windows.** `N/unit` counts requests in fixed windows starting at the first request, persisted in Postgres, shared by all instances of a plugin.
- If `wit-bindgen` output does not compile for the host target, or trips the workspace clippy set, in `malbox-wasm-sdk`: remove `[lints] workspace = true` from that crate; if it still fails, add the crate to the root `exclude` list and build it only with `--target wasm32-wasip2`.
- If the `export_plugin!` macro cannot be used from a dependent crate with `default_bindings_module`: have the fixture and examples call `wit_bindgen::generate!` themselves against `crates/malbox-wasm-sdk/wit` and keep the SDK for helpers and report types only.
- If `wasmtime-wasi 51` and `yara-x`'s wasmtime 48 conflict at link or resolve time: set `wasmtime`/`wasmtime-wasi` to the 48 line `yara-x` uses and adapt the three API points that changed since (`HasSelf` in `add_to_linker`, `WasiCtxView`, `Config::cache`).
- If `Config::cache` does not reuse compiled components across daemon restarts (check: second start loads a 12 MiB JS component in milliseconds): cache explicitly instead, `component.serialize()` to `<cache_dir>/<sha256>-<wasmtime version>.cwasm` and `Component::deserialize_file` on a hit.
- The reference to `/tmp/wasm-spike/host/src/main.rs` is optional reading: it is a working wasmtime 51 host for an earlier version of this interface and may no longer exist.
