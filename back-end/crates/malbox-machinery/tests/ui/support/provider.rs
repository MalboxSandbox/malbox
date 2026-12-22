//! A provider that satisfies `register_provider!` apart from its capability list.

use async_trait::async_trait;
use malbox_machinery::provider::TomlValue;
use malbox_machinery::{
    Allocate, CreateMachineParams, Machine, Snapshot, SnapshotId, SnapshotInfo, StopMode,
};
use std::error::Error;

type Res<T> = Result<T, Box<dyn Error + Send + Sync>>;

pub(super) struct Provider;

impl Provider {
    #[expect(
        clippy::unnecessary_wraps,
        reason = "register_provider! requires a fallible constructor"
    )]
    pub(super) fn new(_config: &TomlValue) -> Result<Self, std::io::Error> {
        Ok(Self)
    }
}

#[async_trait]
impl Allocate for Provider {
    async fn create(&self, _params: &CreateMachineParams) -> Res<Machine> {
        unimplemented!()
    }
    async fn destroy(&self, _machine: &Machine) -> Res<()> {
        unimplemented!()
    }
    async fn start(&self, _machine: &Machine) -> Res<()> {
        unimplemented!()
    }
    async fn stop(&self, _machine: &Machine, _mode: StopMode) -> Res<()> {
        unimplemented!()
    }
    async fn list(&self) -> Res<Vec<Machine>> {
        unimplemented!()
    }
}

#[async_trait]
impl Snapshot for Provider {
    async fn create_snapshot(&self, _machine: &Machine, _name: &str) -> Res<SnapshotId> {
        unimplemented!()
    }
    async fn restore_snapshot(&self, _machine: &Machine, _snapshot: &SnapshotId) -> Res<()> {
        unimplemented!()
    }
    async fn delete_snapshot(&self, _snapshot: &SnapshotId) -> Res<()> {
        unimplemented!()
    }
    async fn list_snapshots(&self, _machine: &Machine) -> Res<Vec<SnapshotInfo>> {
        unimplemented!()
    }
}
