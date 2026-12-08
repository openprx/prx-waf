- **`wasmtime` moves from 47.0.4 to 48.0.11, clearing all 43 of its
  advisories.** The WASM plugin runtime is kept and patched; behaviour is
  unchanged. Fuel metering and the 512 KiB `max_wasm_stack` are configured as
  before and the plugin manager needed no source change. New tests compile a
  minimal module under fuel, check that an infinite loop is stopped by the fuel
  budget, and check that a non-wasm upload is refused.
  The minimum supported Rust version is now 1.95, because wasmtime 48 needs it.
