//! End to end: a host plugin served by `run_host` on the rpc channel, driven
//! by the daemon's `GrpcClient` over the unix socket the plugin dials.

#![cfg(feature = "host-rpc")]

use malbox_plugin_sdk::prelude::*;
use malbox_plugin_sdk::run_host;
use malbox_plugin_transport::daemon::GrpcClient;
use malbox_plugin_transport::env;
use malbox_plugin_transport::grpc::proto;
use prost::Message as _;
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BIG_LEN: usize = 2 * 1024 * 1024;

#[derive(Default)]
struct Recorder {
    events: Mutex<Vec<Event>>,
    stopped: AtomicBool,
}

struct TestPlugin(Arc<Recorder>);

impl Plugin for TestPlugin {}

impl HostPlugin for TestPlugin {
    fn on_task(&self, ctx: &Context) -> Result<()> {
        match ctx.task().config_value("mode") {
            Some("big") => ctx.results().push(PluginResult::file(
                "big",
                ctx.task().sample_path().to_path_buf(),
            )),
            Some("error") => Err(SdkError::Plugin("boom".into())),
            _ => Ok(()),
        }
    }

    fn on_event(&self, event: Event) -> Result<()> {
        self.0.events.lock().expect("events lock").push(event);
        Ok(())
    }

    fn on_stop(&self) -> Result<()> {
        self.0.stopped.store(true, Ordering::SeqCst);
        Ok(())
    }
}

async fn run_task(
    client: &mut GrpcClient,
    task_id: i32,
    sample: &Path,
    mode: &str,
) -> Vec<proto::TaskResult> {
    let config = HashMap::from([("mode".to_owned(), mode.to_owned())]);
    let mut stream = client
        .execute_task(task_id, sample.display().to_string(), config)
        .await
        .expect("execute_task");
    let mut out = Vec::new();
    while let Some(result) = stream.message().await.expect("result stream") {
        let is_final = result.is_final;
        out.push(result);
        if is_final {
            break;
        }
    }
    out
}

async fn pull_all(client: &mut GrpcClient, handle: String) -> Vec<u8> {
    let mut chunks = client.pull_result(handle).await.expect("pull_result");
    let mut pulled = Vec::new();
    while let Some(chunk) = chunks.message().await.expect("chunk stream") {
        pulled.extend_from_slice(&chunk.data);
        if chunk.is_last {
            break;
        }
    }
    pulled
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_plugin_serves_the_rpc_channel() {
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("p.sock");
    let listener = tokio::net::UnixListener::bind(&socket).expect("bind socket");

    // SAFETY: this is the only test in this binary, and the variables are set
    // before the plugin runtime thread that reads them starts.
    unsafe { std::env::set_var(env::PLUGIN_CHANNEL, "rpc") };
    // SAFETY: as above.
    unsafe { std::env::set_var(env::PLUGIN_SOCKET, &socket) };
    // SAFETY: as above.
    unsafe { std::env::set_var(env::STASH_DIR, dir.path().join("stash")) };

    let recorder = Arc::new(Recorder::default());
    let plugin = TestPlugin(Arc::clone(&recorder));
    let runtime =
        std::thread::spawn(move || run_host(plugin, PluginMeta::new("rpc-test", "1.0.0")));

    let (stream, _) = listener.accept().await.expect("accept plugin connection");
    let mut client = GrpcClient::from_unix_stream(stream)
        .await
        .expect("client over the plugin connection");

    let init = client
        .initialize(0, HashMap::new())
        .await
        .expect("initialize");
    assert!(init.success, "{}", init.error_message);
    assert_eq!(init.plugin_api_major, 2);

    // A 2 MiB file result is stashed and pulled separately.
    let sample = dir.path().join("sample.bin");
    let payload = vec![0xA5_u8; BIG_LEN];
    std::fs::write(&sample, &payload).expect("write sample");
    let results = run_task(&mut client, 1, &sample, "big").await;
    let refs: Vec<proto::ResultRef> = results
        .iter()
        .filter(|r| r.kind() == proto::ResultKind::ResultRef)
        .map(|r| proto::ResultRef::decode(r.data.as_slice()).expect("decode ResultRef"))
        .collect();
    assert_eq!(refs.len(), 1, "{results:?}");
    assert_eq!(refs[0].size_bytes, u64::try_from(BIG_LEN).expect("fits"));
    let pulled = pull_all(&mut client, refs[0].handle.clone()).await;
    assert_eq!(pulled.len(), BIG_LEN);
    assert!(pulled == payload, "pulled bytes differ from the file");

    // A failing task ends its stream with a final error result.
    let results = run_task(&mut client, 2, &sample, "error").await;
    let last = results.last().expect("at least the final message");
    assert_eq!(last.kind(), proto::ResultKind::Error);
    assert!(last.is_final);
    assert_eq!(last.data, b"boom");

    // Events reach on_event.
    client
        .deliver_event(&Event::TaskCreated { task_id: 7 })
        .await
        .expect("deliver_event");
    assert_eq!(
        *recorder.events.lock().expect("events lock"),
        vec![Event::TaskCreated { task_id: 7 }]
    );

    // Dropping the client closes the connection and ends the runtime.
    drop(client);
    let deadline = Instant::now() + Duration::from_secs(2);
    while !runtime.is_finished() {
        assert!(
            Instant::now() < deadline,
            "run_host did not return within 2s"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    runtime
        .join()
        .expect("runtime thread")
        .expect("run_host returns Ok");
    assert!(
        recorder.stopped.load(Ordering::SeqCst),
        "on_stop did not run"
    );
}
