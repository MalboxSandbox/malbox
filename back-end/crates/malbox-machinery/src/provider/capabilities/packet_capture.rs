//! Per-detonation capture of a machine's network traffic.

use crate::machine::{Machine, MachineId};
use async_trait::async_trait;
use std::path::Path;

/// Capture of a running machine's network traffic into a pcap file.
#[async_trait]
pub trait PacketCapture: Send + Sync {
    /// Start capturing the machine's network traffic into `output` (pcap).
    ///
    /// # Errors
    ///
    /// Return [`CaptureError::Disabled`] when the operator has not enabled
    /// capture, [`CaptureError::NoInterface`] when the machine has no
    /// capturable interface, and [`CaptureError::Provider`] if the capture
    /// process cannot start.
    async fn start_capture(
        &self,
        machine: &Machine,
        output: &Path,
    ) -> Result<Box<dyn CaptureSession>, CaptureError>;
}

/// A running capture. Dropping it without [`CaptureSession::stop`] must not
/// leave the capture process running.
#[async_trait]
pub trait CaptureSession: Send + Sync {
    /// Stop the capture and flush the file.
    ///
    /// # Errors
    ///
    /// Return [`CaptureError::Provider`] if the capture failed during the
    /// session, cannot be stopped cleanly or its output cannot be read.
    async fn stop(self: Box<Self>) -> Result<CaptureStats, CaptureError>;
}

/// What a finished capture recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureStats {
    /// Host interface the traffic was captured on.
    pub interface: String,
    /// Exact size of the completed pcap file in bytes, including headers.
    pub bytes: u64,
    /// Whether the capture stopped early at the provider's size limit.
    pub truncated: bool,
}

/// Failure to start or finish a packet capture.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CaptureError {
    /// Capture is not enabled in the provider configuration.
    #[error("packet capture is disabled")]
    Disabled,
    /// The machine has no network interface to capture.
    #[error("machine {0} has no network interface to capture")]
    NoInterface(MachineId),
    /// An operational provider error, preserving its original cause.
    #[error("packet capture failed")]
    Provider(#[source] Box<dyn std::error::Error + Send + Sync>),
}
