//! The gRPC service in front of the [`Gateway`].

use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use malbox_gateway_api::proto::close_event::Event;
use malbox_gateway_api::proto::gateway_server::Gateway as Rpc;
use malbox_gateway_api::proto::{
    AttachRequest, AttachResponse, CloseEvent, CloseRequest, FileChunk, GuardRequest,
    GuardResponse, OpenRequest, OpenResponse, ResetRequest, ResetResponse,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use crate::Fault;
use crate::session::{Gateway, Recorded, RecordedFile};

const CHUNK_BYTES: usize = 1 << 20;
const MAX_FILE_BYTES: u64 = 32 << 20;
const MAX_TOTAL_BYTES: u64 = 64 << 20;

impl From<Fault> for Status {
    fn from(fault: Fault) -> Self {
        let message = fault.to_string();
        match fault {
            Fault::Invalid(_) => Self::invalid_argument(message),
            Fault::Exhausted(_) => Self::resource_exhausted(message),
            Fault::Unavailable(_) => Self::unavailable(message),
            Fault::UnknownSession(_) => Self::not_found(message),
            Fault::Command(_) | Fault::Io(_) => Self::internal(message),
        }
    }
}

/// Serves a [`Gateway`] over gRPC.
#[derive(Debug, Clone)]
pub struct Service {
    gateway: Arc<Gateway>,
}

impl Service {
    /// A service for `gateway`.
    #[must_use]
    pub fn new(gateway: Arc<Gateway>) -> Self {
        Self { gateway }
    }
}

/// Run `work` to its end even when the caller goes away: half-made namespaces
/// and rules must not be left behind.
async fn to_the_end<T: Send + 'static>(
    work: impl Future<Output = T> + Send + 'static,
) -> Result<T, Status> {
    tokio::spawn(work)
        .await
        .map_err(|e| Status::internal(e.to_string()))
}

#[tonic::async_trait]
impl Rpc for Service {
    async fn reset(&self, _: Request<ResetRequest>) -> Result<Response<ResetResponse>, Status> {
        let gateway = Arc::clone(&self.gateway);
        to_the_end(async move { gateway.reset().await }).await?;
        Ok(Response::new(ResetResponse {}))
    }

    async fn guard(
        &self,
        request: Request<GuardRequest>,
    ) -> Result<Response<GuardResponse>, Status> {
        let gateway = Arc::clone(&self.gateway);
        let interfaces = request.into_inner().interfaces;
        to_the_end(async move { gateway.guard(interfaces).await }).await??;
        Ok(Response::new(GuardResponse {}))
    }

    async fn open(&self, request: Request<OpenRequest>) -> Result<Response<OpenResponse>, Status> {
        let gateway = Arc::clone(&self.gateway);
        let request = request.into_inner();
        let (answer, opened) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let result = gateway.open(request).await;
            // Nobody will close a session whose caller gave up waiting.
            if let Err(Ok(OpenResponse { session, .. })) = answer.send(result) {
                drop(gateway.close(&session).await);
            }
        });
        let response = opened
            .await
            .map_err(|_| Status::internal("opening the session panicked"))??;
        Ok(Response::new(response))
    }

    async fn attach(
        &self,
        request: Request<AttachRequest>,
    ) -> Result<Response<AttachResponse>, Status> {
        let gateway = Arc::clone(&self.gateway);
        let AttachRequest {
            session,
            address,
            interface,
        } = request.into_inner();
        to_the_end(async move { gateway.attach(&session, &address, &interface).await }).await??;
        Ok(Response::new(AttachResponse {}))
    }

    type CloseStream = ReceiverStream<Result<CloseEvent, Status>>;

    async fn close(
        &self,
        request: Request<CloseRequest>,
    ) -> Result<Response<Self::CloseStream>, Status> {
        let gateway = Arc::clone(&self.gateway);
        let session = request.into_inner().session;
        let recorded = to_the_end(async move { gateway.close(&session).await }).await??;
        let (events, stream) = mpsc::channel(4);
        tokio::task::spawn_blocking(move || send(&recorded, &events));
        Ok(Response::new(ReceiverStream::new(stream)))
    }
}

/// Send the summary and files of a closed session, until the client leaves.
fn send(recorded: &Recorded, events: &mpsc::Sender<Result<CloseEvent, Status>>) {
    let event = |event| {
        events
            .blocking_send(Ok(CloseEvent { event: Some(event) }))
            .is_ok()
    };
    if !event(Event::Summary(recorded.summary.clone())) {
        return;
    }
    let mut left = MAX_TOTAL_BYTES;
    for RecordedFile { path, pcap } in &recorded.files {
        let name = path
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        let limit = left.min(MAX_FILE_BYTES);
        let mut sent = 0;
        let result = read_chunks(path, limit, |data, last, truncated| {
            sent += u64::try_from(data.len()).unwrap_or(u64::MAX);
            // tcpdump stops at its own limit without a trace.
            let full = *pcap && sent >= crate::session::MAX_CAPTURE_BYTES;
            event(Event::Chunk(FileChunk {
                name: name.clone(),
                data,
                last,
                truncated: truncated || (last && full),
                pcap: *pcap,
            }))
        });
        left = left.saturating_sub(sent);
        match result {
            Ok(true) => {}
            Ok(false) => return,
            Err(e) => {
                let _ =
                    events.blocking_send(Err(Status::internal(format!("cannot read {name}: {e}"))));
                return;
            }
        }
    }
}

/// Pass the first `limit` bytes of `path` to `chunk` in pieces, with whether
/// each is the last and whether the file goes on after it. Returns `false`
/// when `chunk` does.
fn read_chunks(
    path: &Path,
    limit: u64,
    mut chunk: impl FnMut(Vec<u8>, bool, bool) -> bool,
) -> std::io::Result<bool> {
    use std::os::unix::fs::OpenOptionsExt;

    // The simulator may have replaced its log by a link to something else.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(path)?;
    let size = file.metadata()?.len();
    let mut left = size.min(limit);
    let mut file = file.take(left);
    loop {
        let len = usize::try_from(left).map_or(CHUNK_BYTES, |left| left.min(CHUNK_BYTES));
        let mut data = vec![0; len];
        file.read_exact(&mut data)?;
        left -= u64::try_from(len).unwrap_or(left);
        let last = left == 0;
        if !chunk(data, last, last && size > limit) {
            return Ok(false);
        }
        if last {
            return Ok(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunks(size: usize, limit: u64) -> Vec<(usize, bool, bool)> {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("file");
        std::fs::write(&path, vec![7; size]).expect("write");
        let mut seen = Vec::new();
        read_chunks(&path, limit, |data, last, truncated| {
            seen.push((data.len(), last, truncated));
            true
        })
        .expect("read");
        seen
    }

    #[test]
    fn files_are_sent_in_pieces_and_cut_at_the_limit() {
        assert_eq!(chunks(0, 100), [(0, true, false)]);
        assert_eq!(chunks(100, 100), [(100, true, false)]);
        assert_eq!(chunks(101, 100), [(100, true, true)]);
        assert_eq!(chunks(5, 0), [(0, true, true)]);
        assert_eq!(
            chunks(CHUNK_BYTES + 1, u64::MAX),
            [(CHUNK_BYTES, false, false), (1, true, false)]
        );
    }

    #[test]
    fn links_are_not_followed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let link = dir.path().join("fakenet.log");
        std::os::unix::fs::symlink("/etc/passwd", &link).expect("link");
        assert!(read_chunks(&link, 100, |_, _, _| true).is_err());
    }
}
