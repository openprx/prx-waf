//! Guards the wasmtime API surface the plugin manager depends on: a minimal
//! core module compiles on an engine with fuel metering and a bounded stack,
//! runs under a fuel budget, and a non-wasm upload is refused at load time.

use uuid::Uuid;
use waf_engine::plugins::manager::LoadPluginParams;
use waf_engine::{PluginAction, PluginManager, WasmPlugin};

/// Hand-assembled module exporting `get_action() -> i32` that returns 1.
const BLOCK_MODULE: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic, version
    0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // type: () -> i32
    0x03, 0x02, 0x01, 0x00, // function 0 uses type 0
    0x07, 0x0e, 0x01, 0x0a, b'g', b'e', b't', b'_', b'a', b'c', b't', b'i', b'o', b'n', 0x00, 0x00, // export
    0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x01, 0x0b, // body: i32.const 1
];

/// Same export, but the body spins forever so the fuel budget must stop it.
const SPIN_MODULE: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic, version
    0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // type: () -> i32
    0x03, 0x02, 0x01, 0x00, // function 0 uses type 0
    0x07, 0x0e, 0x01, 0x0a, b'g', b'e', b't', b'_', b'a', b'c', b't', b'i', b'o', b'n', 0x00, 0x00, // export
    0x0a, 0x0a, 0x01, 0x08, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x00, 0x0b, // loop { br 0 }; unreachable
];

fn plugin(bytes: &[u8]) -> anyhow::Result<WasmPlugin> {
    WasmPlugin::new(
        Uuid::new_v4(),
        "t".into(),
        "1".into(),
        String::new(),
        String::new(),
        true,
        bytes,
    )
}

#[test]
fn minimal_module_compiles_and_runs_with_fuel() {
    let p = plugin(BLOCK_MODULE).expect("minimal module must compile");
    assert_eq!(p.on_request("GET", "/", "203.0.113.9"), PluginAction::Block);
}

#[test]
fn fuel_exhaustion_is_contained() {
    let p = plugin(SPIN_MODULE).expect("spin module must compile");
    // The infinite loop runs out of fuel; the failure maps to Allow. Without
    // fuel metering the call never returns, so run it on its own thread and
    // fail the test on a timeout instead of hanging the whole test job.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let action = p.on_request("GET", "/", "203.0.113.9");
        // The receiver is gone only after a timeout, which already failed the test.
        let _ = tx.send(action);
    });
    let action = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("spin module did not stop within 10s: fuel metering is not enforced");
    assert_eq!(action, PluginAction::Allow);
}

#[test]
fn non_wasm_bytes_are_rejected() {
    assert!(plugin(b"definitely not a wasm module").is_err());
    assert!(plugin(&[]).is_err());
    let truncated = BLOCK_MODULE.get(..12).expect("module is longer than 12 bytes");
    assert!(plugin(truncated).is_err());
}

#[tokio::test]
async fn manager_loads_valid_and_refuses_invalid_upload() {
    let mgr = PluginManager::new();
    let mk = |bytes| LoadPluginParams {
        id: Uuid::new_v4(),
        name: "t".into(),
        version: "1".into(),
        description: String::new(),
        author: String::new(),
        enabled: true,
        host_codes: Vec::new(),
        failure_policy: waf_engine::plugins::PluginFailurePolicy::FailOpen,
        max_memory_bytes: waf_engine::plugins::DEFAULT_MAX_MEMORY_BYTES,
        max_exec_ms: waf_engine::plugins::DEFAULT_MAX_EXEC_MS,
        revision: 1,
        wasm_bytes: bytes,
    };
    assert!(mgr.load(mk(b"not wasm")).await.is_err());
    assert!(mgr.list().await.is_empty());
    mgr.load(mk(BLOCK_MODULE)).await.expect("valid module loads");
    assert_eq!(mgr.list().await.len(), 1);
    assert_eq!(mgr.run_request("GET", "/", "203.0.113.9").await, PluginAction::Block);
}
