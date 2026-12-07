//! Host bindings generated from the worlds of the `malbox:plugin` package.

wasmtime::component::bindgen!({
    path: "../malbox-wasm-sdk/wit",
    world: "plugin",
});

/// The `connector` world. It shares the `host` and `types` interfaces with
/// the `plugin` world, so one linker and one `Host` implementation serve
/// both.
pub(crate) mod connector {
    wasmtime::component::bindgen!({
        path: "../malbox-wasm-sdk/wit",
        world: "connector",
        with: {
            "malbox:plugin/host": crate::bindings::malbox::plugin::host,
            "malbox:plugin/types": crate::bindings::malbox::plugin::types,
        },
    });
}
