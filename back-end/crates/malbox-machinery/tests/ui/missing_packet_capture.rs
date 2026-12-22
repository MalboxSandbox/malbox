#[path = "support/provider.rs"]
mod provider;
use provider::Provider;

malbox_machinery::register_provider!(
    Provider,
    name = "missing-packet-capture",
    capabilities = [PacketCapture],
);

fn main() {}
