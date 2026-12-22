#[path = "support/provider.rs"]
mod provider;
use provider::Provider;

malbox_machinery::register_provider!(
    Provider,
    name = "missing-introspection",
    capabilities = [Introspection],
);

fn main() {}
