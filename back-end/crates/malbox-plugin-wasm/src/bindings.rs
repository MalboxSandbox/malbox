//! Host bindings generated from the `malbox:plugin` world.

wasmtime::component::bindgen!({
    path: "../malbox-wasm-sdk/wit",
    world: "plugin",
});
