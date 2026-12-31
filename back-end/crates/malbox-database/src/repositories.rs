//! Repository functions, one module per database table.

/// API keys and the principals they authenticate.
pub mod api_keys;
/// Files extracted or produced during analysis tasks.
pub mod artifacts;
/// Append-only log of security-relevant actions.
pub mod audit;
/// User-defined transforms applied to plugin output.
pub mod custom_transforms;
/// Hunts: saved YARA rules, their runs, livehunts, matches and alerts.
pub mod hunts;
/// Base VM images that machines and snapshots are built from.
pub mod images;
/// Indicators of compromise, their sightings, stored enrichments and lookups.
pub mod indicators;
/// Diagnostic logs plugins and guests produced per job.
pub mod job_logs;
/// Analysis jobs that group a sample's tasks.
pub mod jobs;
/// Analysis machines and their lifecycle state.
pub mod machinery;
/// Reports produced by plugins for tasks, samples, and artifacts.
pub mod plugin_reports;
/// Key/value store and rate-limit windows of WASM plugins.
pub mod plugin_store;
/// Records of machine provisioning attempts.
pub mod provision_runs;
/// Provisioning recipes describing how machines are built.
pub mod recipes;
/// Self-registrations waiting for an administrator's approval.
pub mod registrations;
/// Cache of plugin results keyed by input, for reuse across jobs.
pub mod result_cache;
/// Aggregated verdicts per sample.
pub mod sample_verdicts;
/// Submitted samples and their metadata.
pub mod samples;
/// Browser sessions and the principals they authenticate.
pub mod sessions;
/// VM snapshots taken of provisioned machines.
pub mod snapshots;
/// Individual analysis tasks and their scheduling state.
pub mod tasks;
/// Local user accounts and their roles.
pub mod users;
