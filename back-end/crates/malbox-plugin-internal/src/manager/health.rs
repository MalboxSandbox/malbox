//! Background loop that probes idle instances, retires failed ones and tops
//! every pool up to its minimum.

use std::sync::Arc;
use std::time::Instant;

use tokio::task::JoinHandle;
use tokio::time::Duration;
use tracing::{debug, trace, warn};

use crate::manager::ManagerCore;
use crate::manager::instance::{PluginLifecycle, StopMode, stop_instance};

/// Spawn the health loop: one top-up pass right away, then every `interval`
/// a probe of every idle instance, the removal of failed ones and a top-up,
/// until the manager's token is cancelled.
pub(super) fn spawn_health_check_loop(
    core: Arc<ManagerCore>,
    interval: Duration,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        core.fill_pools().await;
        loop {
            tokio::select! {
                () = tokio::time::sleep(interval) => {}
                () = core.token.cancelled() => {
                    debug!("health check loop: shutdown signal received, exiting");
                    break;
                }
            }
            probe_instances(&core).await;
            retire_failed(&core).await;
            core.fill_pools().await;
        }
    })
}

/// Mark every idle instance that is dead or unresponsive as failed.
async fn probe_instances(core: &ManagerCore) {
    let mut probed = 0_usize;
    for (plugin_id, pool) in core.pool_list() {
        let instances = pool.lock().await.instances.clone();
        for lock in instances {
            // A held lock means the instance is executing or releasing a task:
            // alive by definition, so skipping is correct.
            let Ok(mut instance) = lock.try_lock() else {
                trace!(plugin = %plugin_id, "instance busy, skipping health check");
                continue;
            };
            if !instance.lifecycle.can_acquire() {
                continue;
            }
            probed += 1;
            let healthy =
                instance.workload.is_alive().await && instance.channel.check_responsive().await;
            if healthy {
                instance.last_health_check = Some(Instant::now());
            } else {
                let reason = format!(
                    "{} plugin '{plugin_id}' failed health check",
                    instance.workload.kind()
                );
                warn!(reason = %reason, "Plugin failed health check");
                instance.lifecycle = PluginLifecycle::Failed { reason };
            }
        }
    }
    trace!(probed, "health check cycle complete");
}

/// Stop and remove every failed or stopped instance not held by a task.
async fn retire_failed(core: &ManagerCore) {
    for (plugin_id, pool) in core.pool_list() {
        let mut pool = pool.lock().await;
        let retired = pool.take(|instance| instance.lifecycle.is_retired());
        for lock in retired {
            debug!(plugin = %plugin_id, "removing failed plugin instance");
            // Stopped under the pool lock, so its channels are dropped before
            // a replacement can open them.
            stop_instance(&mut *lock.lock().await, StopMode::Kill).await;
        }
    }
}
