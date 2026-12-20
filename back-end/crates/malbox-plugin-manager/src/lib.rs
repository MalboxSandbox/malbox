//! Daemon-side plugin infrastructure: discovers plugins on disk, manages their
//! lifecycles, and talks to them over IPC (host) or gRPC (guest).

/// Discovery of installed plugins, hot-reload watching, and immutable snapshots.
pub mod discovery;
pub mod manager;
