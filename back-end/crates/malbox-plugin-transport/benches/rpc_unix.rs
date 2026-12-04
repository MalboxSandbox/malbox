//! Round-trip latency and streaming throughput of the plugin gRPC service over
//! a unix socket, the restricted-plugin channel.
//!
//! An in-process `PluginService` server runs on one end of
//! `UnixStream::pair()`; the daemon's `GrpcClient::from_unix_stream` drives the
//! other end. Responses up to 1 MiB travel as one `TaskResult` from
//! `execute_task`; larger ones (above `MAX_MESSAGE_BYTES`) are streamed by
//! `pull_result` in chunks, like stashed results.
//!
//! Run with `cargo bench -p malbox-plugin-transport --bench rpc_unix --features grpc`.

#![expect(
    clippy::print_stdout,
    reason = "a benchmark reports its table on stdout"
)]

use malbox_plugin_transport::daemon::GrpcClient;
use malbox_plugin_transport::grpc::proto;
use malbox_plugin_transport::plugin::{
    LogEntryStream, PluginService, PluginServiceServer, ResultChunkStream, TaskResultStream,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_stream::StreamExt as _;
use tonic::{Request, Response, Status};

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;

/// Size of the shared payload every response is sliced from.
const PAYLOAD_BYTES: usize = MIB;

/// Config key carrying the requested `execute_task` response size.
const SIZE_KEY: &str = "bench.size";

/// Serves byte payloads of a requested size; every other RPC is unimplemented.
struct BenchServer {
    payload: Arc<[u8]>,
}

/// Parse a `pull_result` handle of the form `<total bytes>:<chunk bytes>`.
fn parse_handle(handle: &str) -> Option<(usize, usize)> {
    let (total, chunk) = handle.split_once(':')?;
    let chunk: usize = chunk.parse().ok()?;
    if chunk == 0 || chunk > PAYLOAD_BYTES {
        return None;
    }
    Some((total.parse().ok()?, chunk))
}

#[tonic::async_trait]
impl PluginService for BenchServer {
    type ExecuteTaskStream = TaskResultStream;
    type StreamLogsStream = LogEntryStream;
    type PullResultStream = ResultChunkStream;

    async fn initialize(
        &self,
        _: Request<proto::InitializeRequest>,
    ) -> Result<Response<proto::InitializeResponse>, Status> {
        Err(Status::unimplemented("initialize"))
    }

    async fn health_check(
        &self,
        _: Request<proto::HealthCheckRequest>,
    ) -> Result<Response<proto::HealthCheckResponse>, Status> {
        Ok(Response::new(proto::HealthCheckResponse {
            ready: true,
            reason: String::new(),
        }))
    }

    async fn shutdown(
        &self,
        _: Request<proto::ShutdownRequest>,
    ) -> Result<Response<proto::ShutdownResponse>, Status> {
        Err(Status::unimplemented("shutdown"))
    }

    async fn execute_task(
        &self,
        request: Request<proto::TaskRequest>,
    ) -> Result<Response<Self::ExecuteTaskStream>, Status> {
        let request = request.into_inner();
        let size: usize = request
            .config
            .get(SIZE_KEY)
            .and_then(|v| v.parse().ok())
            .filter(|n| *n <= PAYLOAD_BYTES)
            .ok_or_else(|| Status::invalid_argument("bad bench.size"))?;
        let result = proto::TaskResult {
            task_id: request.task_id,
            result_name: "bench".into(),
            data: self.payload[..size].to_vec(),
            format: proto::ResultFormat::Bytes.into(),
            is_final: true,
            kind: proto::ResultKind::Result.into(),
            artifact: None,
        };
        Ok(Response::new(Box::pin(tokio_stream::once(Ok(result)))))
    }

    async fn stop_task(
        &self,
        _: Request<proto::StopTaskRequest>,
    ) -> Result<Response<proto::StopTaskResponse>, Status> {
        Err(Status::unimplemented("stop_task"))
    }

    async fn stream_logs(
        &self,
        _: Request<proto::LogStreamRequest>,
    ) -> Result<Response<Self::StreamLogsStream>, Status> {
        Err(Status::unimplemented("stream_logs"))
    }

    async fn pull_result(
        &self,
        request: Request<proto::PullResultRequest>,
    ) -> Result<Response<Self::PullResultStream>, Status> {
        let (total, chunk) = parse_handle(&request.get_ref().handle)
            .ok_or_else(|| Status::invalid_argument("bad handle"))?;
        let payload = Arc::clone(&self.payload);
        let count = total.div_ceil(chunk);
        let chunks = (0..count).map(move |i| {
            let len = chunk.min(total - i * chunk);
            Ok(proto::ResultChunk {
                data: payload[..len].to_vec(),
                index: u32::try_from(i).expect("chunk index fits u32"),
                is_last: i + 1 == count,
            })
        });
        Ok(Response::new(Box::pin(tokio_stream::iter(chunks))))
    }

    async fn deliver_event(
        &self,
        _: Request<proto::PluginEvent>,
    ) -> Result<Response<proto::DeliverEventResponse>, Status> {
        Ok(Response::new(proto::DeliverEventResponse {}))
    }
}

/// One `execute_task` round trip returning a single `size`-byte `TaskResult`.
async fn task_round_trip(client: &mut GrpcClient, config: &HashMap<String, String>, size: usize) {
    let mut stream = client
        .execute_task(1, String::new(), config.clone())
        .await
        .expect("execute_task");
    let mut received = 0;
    while let Some(result) = stream.next().await {
        received += result.expect("task result").data.len();
    }
    assert_eq!(received, size, "execute_task returned the requested size");
}

/// One `pull_result` round trip streaming `total` bytes in `chunk`-byte pieces.
async fn pull_round_trip(client: &mut GrpcClient, total: usize, chunk: usize) {
    let mut stream = client
        .pull_result(format!("{total}:{chunk}"))
        .await
        .expect("pull_result");
    let mut received = 0;
    while let Some(piece) = stream.next().await {
        received += piece.expect("result chunk").data.len();
    }
    assert_eq!(received, total, "pull_result streamed the requested size");
}

/// What a latency row measures.
#[derive(Clone, Copy)]
enum Rpc {
    /// `execute_task` answering with one `TaskResult` of this many bytes.
    Task(usize),
    /// `pull_result` streaming `total` bytes in `chunk`-byte chunks.
    Pull { total: usize, chunk: usize },
}

impl Rpc {
    fn bytes(self) -> usize {
        match self {
            Self::Task(size) => size,
            Self::Pull { total, .. } => total,
        }
    }

    fn label(self) -> String {
        match self {
            Self::Task(_) => "execute_task, 1 TaskResult".into(),
            Self::Pull { total, chunk } => {
                format!("pull_result, {} x {}", total / chunk, human(chunk))
            }
        }
    }

    async fn run(self, client: &mut GrpcClient, config: &HashMap<String, String>) {
        match self {
            Self::Task(size) => task_round_trip(client, config, size).await,
            Self::Pull { total, chunk } => pull_round_trip(client, total, chunk).await,
        }
    }
}

fn human(bytes: usize) -> String {
    if bytes >= MIB {
        format!("{} MiB", bytes / MIB)
    } else if bytes >= KIB {
        format!("{} KiB", bytes / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Nearest-rank percentile of sorted samples.
fn percentile(sorted: &[Duration], pct: usize) -> Duration {
    let rank = (sorted.len() * pct).div_ceil(100).max(1);
    sorted[rank - 1]
}

fn millis(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// Bytes per second expressed in GB/s (10^9 bytes).
fn gb_per_sec(bytes: usize, elapsed: Duration) -> f64 {
    let bytes = u32::try_from(bytes / MIB).expect("benchmark sizes fit u32 MiB");
    f64::from(bytes) * 1_048_576.0 / elapsed.as_secs_f64() / 1e9
}

async fn latency_row(client: &mut GrpcClient, rpc: Rpc, iterations: usize) {
    let config = HashMap::from([(SIZE_KEY.to_owned(), rpc.bytes().to_string())]);
    for _ in 0..iterations.div_ceil(10) {
        rpc.run(client, &config).await;
    }
    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        rpc.run(client, &config).await;
        samples.push(start.elapsed());
    }
    samples.sort_unstable();
    println!(
        "{:>8}  {:<28} {:>6}  {:>10.3}  {:>10.3}",
        human(rpc.bytes()),
        rpc.label(),
        iterations,
        millis(percentile(&samples, 50)),
        millis(percentile(&samples, 99)),
    );
}

async fn throughput_row(client: &mut GrpcClient, total: usize, chunk: usize, runs: usize) {
    pull_round_trip(client, total, chunk).await;
    let mut best = Duration::MAX;
    let mut sum = Duration::ZERO;
    for _ in 0..runs {
        let start = Instant::now();
        pull_round_trip(client, total, chunk).await;
        let elapsed = start.elapsed();
        best = best.min(elapsed);
        sum += elapsed;
    }
    let mean = sum / u32::try_from(runs).expect("run count fits u32");
    println!(
        "{:>8}  {:<28} {:>6}  {:>10.2}  {:>10.2}",
        human(total),
        format!("pull_result, {} chunks", human(chunk)),
        runs,
        gb_per_sec(total, mean),
        gb_per_sec(total, best),
    );
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let (client_end, server_end) = tokio::net::UnixStream::pair().expect("socket pair");
    let server = BenchServer {
        payload: vec![0xA5; PAYLOAD_BYTES].into(),
    };
    let serve = tokio::spawn(async move {
        let incoming =
            tokio_stream::once(Ok::<_, std::io::Error>(server_end)).chain(tokio_stream::pending());
        tonic::transport::Server::builder()
            .add_service(PluginServiceServer::new(server))
            .serve_with_incoming(incoming)
            .await
    });

    let mut client = GrpcClient::from_unix_stream(client_end)
        .await
        .expect("client over the socket pair");
    assert!(
        client.health_check().await.expect("health check").ready,
        "bench server reports ready"
    );

    println!("round trip over a unix socket pair (release build)");
    println!(
        "{:>8}  {:<28} {:>6}  {:>10}  {:>10}",
        "size", "rpc", "iters", "p50 ms", "p99 ms"
    );
    let rows = [
        (Rpc::Task(64), 5000),
        (Rpc::Task(4 * KIB), 5000),
        (Rpc::Task(64 * KIB), 2000),
        (Rpc::Task(MIB), 500),
        (
            Rpc::Pull {
                total: MIB,
                chunk: 64 * KIB,
            },
            500,
        ),
        (
            Rpc::Pull {
                total: 16 * MIB,
                chunk: 64 * KIB,
            },
            50,
        ),
        (
            Rpc::Pull {
                total: 16 * MIB,
                chunk: MIB,
            },
            50,
        ),
    ];
    for (rpc, iterations) in rows {
        latency_row(&mut client, rpc, iterations).await;
    }

    println!();
    println!("streaming throughput (GB/s = 10^9 bytes/s)");
    println!(
        "{:>8}  {:<28} {:>6}  {:>10}  {:>10}",
        "total", "rpc", "runs", "mean GB/s", "best GB/s"
    );
    throughput_row(&mut client, 512 * MIB, 64 * KIB, 5).await;
    throughput_row(&mut client, 512 * MIB, MIB, 5).await;

    drop(client);
    serve.abort();
}
