//! Build script: compiles the gateway protobuf definitions with tonic.

fn main() {
    tonic_prost_build::configure()
        // The client connects through its own Unix socket connector.
        .build_transport(false)
        .compile_protos(&["proto/gateway.proto"], &["proto"])
        .expect("Failed to compile gateway.proto");
}
