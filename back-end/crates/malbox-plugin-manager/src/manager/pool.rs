//! Instance pools: every registered host plugin runs as between `min` and
//! `max` instances of its [`PoolPolicy`](crate::discovery::types::PoolPolicy),
//! each serving one task at a time.

use std::sync::Arc;

use tokio::sync::Mutex;

use crate::manager::instance::PluginInstance;

/// The instances of one plugin.
#[derive(Default)]
pub(crate) struct Pool {
    /// Running instances, idle or busy.
    pub(crate) instances: Vec<Arc<Mutex<PluginInstance>>>,
    /// Instances being spawned right now; they count against `max`.
    pub(crate) starting: usize,
}

impl Pool {
    /// Instances running or being spawned.
    pub(crate) fn size(&self) -> usize {
        self.instances.len() + self.starting
    }

    /// Remove and return every instance `retire` selects. Instances whose
    /// lock is held (executing or releasing a task) are never selected.
    pub(crate) fn take(
        &mut self,
        mut retire: impl FnMut(&PluginInstance) -> bool,
    ) -> Vec<Arc<Mutex<PluginInstance>>> {
        let mut taken = Vec::new();
        self.instances.retain(|lock| {
            let retired = lock.try_lock().is_ok_and(|instance| retire(&instance));
            if retired {
                taken.push(Arc::clone(lock));
            }
            !retired
        });
        taken
    }
}
