//! Sandboxed WebAssembly plugin runtime and manager.
//!
//! Each plugin is compiled once into a `wasmtime::Module` and instantiated
//! per request inside a bounded `wasmtime::Store` with:
//! - linear memory ceiling (`StoreLimitsBuilder::memory_size`)
//! - deterministic fuel cap (`FUEL_PER_CALL`)
//! - wall-clock epoch interruption (`max_exec_ms`)
//! - safe host-import ABI under `"env"` (`get_method`, `get_path`,
//!   `get_client_ip`, `get_host`) so linear memory offset 0 is never clobbered
//! - explicit site binding (`host_codes`: empty = global, non-empty = listed
//!   sites only) and per-plugin failure policy (`fail_open` or `fail_closed`).
//!
//! Exported entrypoint:
//! - `on_request() -> i32` (or fallback `get_action() -> i32`):
//!   `0` = Allow, `1` = Block, `2` = Log.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};
use uuid::Uuid;
use wasmtime::{Caller, Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

/// Default maximum WASM linear memory (16 MiB).
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;
/// Hard ceiling on configurable WASM linear memory (64 MiB).
pub const HARD_MAX_MEMORY_BYTES: usize = 64 * 1024 * 1024;
/// Default maximum per-call execution time (50 ms).
pub const DEFAULT_MAX_EXEC_MS: u32 = 50;
/// Hard ceiling on configurable per-call execution time (500 ms).
pub const HARD_MAX_EXEC_MS: u32 = 500;
/// Fuel granted per invocation (≈ 10 million instructions).
const FUEL_PER_CALL: u64 = 10_000_000;

// ─── Plugin action & failure policy ───────────────────────────────────────────

/// Decision returned by a WASM plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginAction {
    Allow = 0,
    Block = 1,
    Log = 2,
}

impl TryFrom<i32> for PluginAction {
    type Error = ();
    fn try_from(v: i32) -> Result<Self, Self::Error> {
        match v {
            0 => Ok(Self::Allow),
            1 => Ok(Self::Block),
            2 => Ok(Self::Log),
            _ => Err(()),
        }
    }
}

/// Behaviour when a plugin traps, exhausts fuel/memory, or exceeds its time budget.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginFailurePolicy {
    #[default]
    FailOpen,
    FailClosed,
}

impl PluginFailurePolicy {
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fail_open" => Some(Self::FailOpen),
            "fail_closed" => Some(Self::FailClosed),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FailOpen => "fail_open",
            Self::FailClosed => "fail_closed",
        }
    }
}

/// Live execution counters for one plugin.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PluginStats {
    pub invocations: u64,
    pub blocks: u64,
    pub logs: u64,
    pub errors: u64,
    pub timeouts: u64,
}

#[derive(Default)]
struct PluginCounters {
    invocations: AtomicU64,
    blocks: AtomicU64,
    logs: AtomicU64,
    errors: AtomicU64,
    timeouts: AtomicU64,
}

impl PluginCounters {
    fn snapshot(&self) -> PluginStats {
        PluginStats {
            invocations: self.invocations.load(Ordering::Relaxed),
            blocks: self.blocks.load(Ordering::Relaxed),
            logs: self.logs.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            timeouts: self.timeouts.load(Ordering::Relaxed),
        }
    }
}

/// Result when a plugin returns `Block` or `Log` (or triggers `FailClosed`).
#[derive(Debug, Clone)]
pub struct PluginMatch {
    pub plugin_id: Uuid,
    pub plugin_name: String,
    pub sha256: String,
    pub action: PluginAction,
    pub detail: String,
}

// ─── Plugin info ──────────────────────────────────────────────────────────────

/// Metadata describing a loaded plugin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginInfo {
    pub id: Uuid,
    pub name: String,
    pub version: String,
    pub description: String,
    pub author: String,
    pub enabled: bool,
    pub host_codes: Vec<String>,
    pub failure_policy: PluginFailurePolicy,
    pub max_memory_bytes: usize,
    pub max_exec_ms: u32,
    pub sha256: String,
    pub revision: i64,
    pub stats: PluginStats,
}

// ─── Store host state & safe ABI ──────────────────────────────────────────────

struct PluginHostState {
    limits: StoreLimits,
    method: String,
    path: String,
    client_ip: String,
    host: String,
}

fn copy_to_wasm_memory(caller: &mut Caller<'_, PluginHostState>, ptr: i32, max_len: i32, data: &[u8]) -> i32 {
    let (Ok(offset), Ok(cap)) = (usize::try_from(ptr), usize::try_from(max_len)) else {
        return -1;
    };
    let Some(mem) = caller.get_export("memory").and_then(wasmtime::Extern::into_memory) else {
        return -1;
    };
    let n = data.len().min(cap);
    let Some(slice) = data.get(..n) else {
        return -1;
    };
    if mem.write(caller, offset, slice).is_err() {
        return -1;
    }
    i32::try_from(n).unwrap_or(-1)
}

fn build_linker(engine: &Engine) -> anyhow::Result<Linker<PluginHostState>> {
    let mut linker: Linker<PluginHostState> = Linker::new(engine);
    linker.func_wrap(
        "env",
        "get_method",
        |mut caller: Caller<'_, PluginHostState>, ptr: i32, max_len: i32| -> i32 {
            let data = caller.data().method.clone();
            copy_to_wasm_memory(&mut caller, ptr, max_len, data.as_bytes())
        },
    )?;
    linker.func_wrap(
        "env",
        "get_path",
        |mut caller: Caller<'_, PluginHostState>, ptr: i32, max_len: i32| -> i32 {
            let data = caller.data().path.clone();
            copy_to_wasm_memory(&mut caller, ptr, max_len, data.as_bytes())
        },
    )?;
    linker.func_wrap(
        "env",
        "get_client_ip",
        |mut caller: Caller<'_, PluginHostState>, ptr: i32, max_len: i32| -> i32 {
            let data = caller.data().client_ip.clone();
            copy_to_wasm_memory(&mut caller, ptr, max_len, data.as_bytes())
        },
    )?;
    linker.func_wrap(
        "env",
        "get_host",
        |mut caller: Caller<'_, PluginHostState>, ptr: i32, max_len: i32| -> i32 {
            let data = caller.data().host.clone();
            copy_to_wasm_memory(&mut caller, ptr, max_len, data.as_bytes())
        },
    )?;
    Ok(linker)
}

/// Compute lowercase hex SHA-256 of WASM bytecode.
#[must_use]
pub fn wasm_sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

// ─── Single loaded plugin ─────────────────────────────────────────────────────

/// A compiled and ready-to-execute sandboxed WASM plugin.
pub struct WasmPlugin {
    pub id: Uuid,
    pub name: String,
    pub version: String,
    pub description: String,
    pub author: String,
    pub enabled: bool,
    pub host_codes: Vec<String>,
    pub failure_policy: PluginFailurePolicy,
    pub max_memory_bytes: usize,
    pub max_exec_ms: u32,
    pub sha256: String,
    pub revision: i64,
    engine: Engine,
    module: Module,
    counters: Arc<PluginCounters>,
}

/// Parameters for loading a WASM plugin.
pub struct LoadPluginParams<'a> {
    pub id: Uuid,
    pub name: String,
    pub version: String,
    pub description: String,
    pub author: String,
    pub enabled: bool,
    pub host_codes: Vec<String>,
    pub failure_policy: PluginFailurePolicy,
    pub max_memory_bytes: usize,
    pub max_exec_ms: u32,
    pub revision: i64,
    pub wasm_bytes: &'a [u8],
}

impl WasmPlugin {
    /// Compile and validate a WASM binary into a sandboxed plugin.
    pub fn from_params(params: &LoadPluginParams<'_>) -> anyhow::Result<Self> {
        let mut cfg = Config::new();
        cfg.consume_fuel(true);
        cfg.epoch_interruption(true);
        cfg.max_wasm_stack(512 * 1024);
        let engine = Engine::new(&cfg)?;
        let module = Module::new(&engine, params.wasm_bytes)?;
        // Verify all module imports can be linked against our safe ABI now,
        // before storing or activating the plugin.
        let linker = build_linker(&engine)?;
        let limits = StoreLimitsBuilder::new()
            .memory_size(params.max_memory_bytes.clamp(64 * 1024, HARD_MAX_MEMORY_BYTES))
            .instances(1)
            .build();
        let mut probe_store = Store::new(
            &engine,
            PluginHostState {
                limits,
                method: String::new(),
                path: String::new(),
                client_ip: String::new(),
                host: String::new(),
            },
        );
        probe_store.limiter(|s| &mut s.limits);
        probe_store.set_fuel(FUEL_PER_CALL)?;
        probe_store.set_epoch_deadline(1);
        let _ = linker.instantiate(&mut probe_store, &module)?;

        Ok(Self {
            id: params.id,
            name: params.name.clone(),
            version: params.version.clone(),
            description: params.description.clone(),
            author: params.author.clone(),
            enabled: params.enabled,
            host_codes: params.host_codes.clone(),
            failure_policy: params.failure_policy,
            max_memory_bytes: params.max_memory_bytes.clamp(64 * 1024, HARD_MAX_MEMORY_BYTES),
            max_exec_ms: params.max_exec_ms.clamp(1, HARD_MAX_EXEC_MS),
            sha256: wasm_sha256(params.wasm_bytes),
            revision: params.revision,
            engine,
            module,
            counters: Arc::new(PluginCounters::default()),
        })
    }

    /// Backwards-compatible constructor using default sandbox limits and global scope.
    pub fn new(
        id: Uuid,
        name: String,
        version: String,
        description: String,
        author: String,
        enabled: bool,
        wasm_bytes: &[u8],
    ) -> anyhow::Result<Self> {
        Self::from_params(&LoadPluginParams {
            id,
            name,
            version,
            description,
            author,
            enabled,
            host_codes: Vec::new(),
            failure_policy: PluginFailurePolicy::FailOpen,
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_exec_ms: DEFAULT_MAX_EXEC_MS,
            revision: 1,
            wasm_bytes,
        })
    }

    /// Whether this plugin applies to site `host_code`.
    #[must_use]
    pub fn applies_to_site(&self, host_code: &str) -> bool {
        self.host_codes.is_empty()
            || self
                .host_codes
                .iter()
                .any(|c| c == "*" || c.eq_ignore_ascii_case(host_code))
    }

    /// Execute `on_request` with method / path / client IP / host context.
    pub fn on_request_with_host(
        &self,
        method: &str,
        path: &str,
        client_ip: &str,
        host: &str,
    ) -> (PluginAction, Option<String>) {
        if !self.enabled {
            return (PluginAction::Allow, None);
        }
        self.counters.invocations.fetch_add(1, Ordering::Relaxed);
        let started = Instant::now();
        match self.run_request(method, path, client_ip, host) {
            Ok(action) => {
                match action {
                    PluginAction::Block => {
                        self.counters.blocks.fetch_add(1, Ordering::Relaxed);
                    }
                    PluginAction::Log => {
                        self.counters.logs.fetch_add(1, Ordering::Relaxed);
                    }
                    PluginAction::Allow => {}
                }
                (action, None)
            }
            Err(e) => {
                self.counters.errors.fetch_add(1, Ordering::Relaxed);
                let msg = format!("{e:#}");
                let timed_out = started.elapsed() >= Duration::from_millis(u64::from(self.max_exec_ms))
                    || msg.contains("epoch")
                    || msg.contains("fuel");
                if timed_out {
                    self.counters.timeouts.fetch_add(1, Ordering::Relaxed);
                }
                warn!(
                    plugin = %self.name,
                    failure_policy = self.failure_policy.as_str(),
                    timed_out,
                    "WASM plugin execution failed: {msg}"
                );
                match self.failure_policy {
                    PluginFailurePolicy::FailOpen => (PluginAction::Allow, Some(msg)),
                    PluginFailurePolicy::FailClosed => {
                        self.counters.blocks.fetch_add(1, Ordering::Relaxed);
                        (PluginAction::Block, Some(format!("fail_closed: {msg}")))
                    }
                }
            }
        }
    }

    /// Execute `on_request` with method / path / client IP context.
    pub fn on_request(&self, method: &str, path: &str, client_ip: &str) -> PluginAction {
        self.on_request_with_host(method, path, client_ip, "").0
    }

    fn run_request(&self, method: &str, path: &str, client_ip: &str, host: &str) -> anyhow::Result<PluginAction> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.max_memory_bytes)
            .instances(1)
            .build();
        let mut store = Store::new(
            &self.engine,
            PluginHostState {
                limits,
                method: method.to_owned(),
                path: path.to_owned(),
                client_ip: client_ip.to_owned(),
                host: host.to_owned(),
            },
        );
        store.limiter(|s| &mut s.limits);
        store.set_fuel(FUEL_PER_CALL)?;
        store.set_epoch_deadline(1);

        // Arm a wall-clock epoch deadline thread if execution takes longer than
        // `max_exec_ms`; cancelled immediately on return.
        let done = Arc::new(AtomicBool::new(false));
        let done_clone = Arc::clone(&done);
        let engine_clone = self.engine.clone();
        let timeout = Duration::from_millis(u64::from(self.max_exec_ms));
        let _watchdog = std::thread::spawn(move || {
            std::thread::sleep(timeout);
            if !done_clone.load(Ordering::Relaxed) {
                engine_clone.increment_epoch();
            }
        });

        let linker = build_linker(&self.engine)?;
        let instance = linker.instantiate(&mut store, &self.module)?;

        let action_code = if let Ok(func) = instance.get_typed_func::<(), i32>(&mut store, "on_request") {
            func.call(&mut store, ())?
        } else if let Ok(func) = instance.get_typed_func::<(), i32>(&mut store, "get_action") {
            func.call(&mut store, ())?
        } else {
            0
        };
        done.store(true, Ordering::Relaxed);

        Ok(PluginAction::try_from(action_code).unwrap_or(PluginAction::Allow))
    }

    /// Read a plugin name/version string from WASM memory exports.
    pub fn read_string_export(&self, ptr_export: &str, len_export: &str) -> Option<String> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.max_memory_bytes)
            .instances(1)
            .build();
        let mut store = Store::new(
            &self.engine,
            PluginHostState {
                limits,
                method: String::new(),
                path: String::new(),
                client_ip: String::new(),
                host: String::new(),
            },
        );
        store.limiter(|s| &mut s.limits);
        store.set_fuel(1_000_000).ok()?;
        store.set_epoch_deadline(1);
        let linker = build_linker(&self.engine).ok()?;
        let instance = linker.instantiate(&mut store, &self.module).ok()?;
        let mem = instance.get_memory(&mut store, "memory")?;

        let ptr_i32 = instance
            .get_typed_func::<(), i32>(&mut store, ptr_export)
            .ok()?
            .call(&mut store, ())
            .ok()?;
        let len_i32 = instance
            .get_typed_func::<(), i32>(&mut store, len_export)
            .ok()?
            .call(&mut store, ())
            .ok()?;

        let ptr = usize::try_from(ptr_i32).ok()?;
        let len = usize::try_from(len_i32).ok()?;

        let data = mem.data(&store);
        if ptr.checked_add(len).is_some_and(|end| end <= data.len()) {
            data.get(ptr..ptr + len)
                .and_then(|slice| std::str::from_utf8(slice).ok())
                .map(ToOwned::to_owned)
        } else {
            None
        }
    }

    #[must_use]
    pub fn info(&self) -> PluginInfo {
        PluginInfo {
            id: self.id,
            name: self.name.clone(),
            version: self.version.clone(),
            description: self.description.clone(),
            author: self.author.clone(),
            enabled: self.enabled,
            host_codes: self.host_codes.clone(),
            failure_policy: self.failure_policy,
            max_memory_bytes: self.max_memory_bytes,
            max_exec_ms: self.max_exec_ms,
            sha256: self.sha256.clone(),
            revision: self.revision,
            stats: self.counters.snapshot(),
        }
    }
}

// ─── Plugin manager ───────────────────────────────────────────────────────────

/// Thread-safe registry of loaded WASM plugins.
pub struct PluginManager {
    plugins: RwLock<HashMap<Uuid, Arc<WasmPlugin>>>,
}

impl PluginManager {
    #[must_use]
    pub fn new() -> Self {
        Self {
            plugins: RwLock::new(HashMap::new()),
        }
    }

    /// Load (or reload) a plugin from its binary bytes and sandbox settings.
    pub async fn load(&self, params: LoadPluginParams<'_>) -> anyhow::Result<PluginInfo> {
        let plugin = WasmPlugin::from_params(&params)?;
        let info = plugin.info();
        {
            let mut map = self.plugins.write().await;
            map.insert(params.id, Arc::new(plugin));
        }
        info!(plugin = %info.name, sha256 = %info.sha256, "WASM plugin loaded");
        Ok(info)
    }

    /// Remove a plugin by ID.
    pub async fn unload(&self, id: Uuid) -> bool {
        let removed = {
            let mut map = self.plugins.write().await;
            map.remove(&id).is_some()
        };
        if removed {
            debug!(plugin_id = %id, "WASM plugin unloaded");
        }
        removed
    }

    /// Enable or disable a plugin without unloading it.
    pub async fn set_enabled(&self, id: Uuid, enabled: bool) -> bool {
        let mut wmap = self.plugins.write().await;
        let Some(existing) = wmap.remove(&id) else {
            return false;
        };
        let updated = WasmPlugin {
            enabled,
            id: existing.id,
            name: existing.name.clone(),
            version: existing.version.clone(),
            description: existing.description.clone(),
            author: existing.author.clone(),
            host_codes: existing.host_codes.clone(),
            failure_policy: existing.failure_policy,
            max_memory_bytes: existing.max_memory_bytes,
            max_exec_ms: existing.max_exec_ms,
            sha256: existing.sha256.clone(),
            revision: existing.revision,
            engine: existing.engine.clone(),
            module: existing.module.clone(),
            counters: Arc::clone(&existing.counters),
        };
        wmap.insert(id, Arc::new(updated));
        true
    }

    /// Update site bindings and sandbox limits of an already loaded plugin.
    pub async fn update_policy(
        &self,
        id: Uuid,
        host_codes: Vec<String>,
        failure_policy: PluginFailurePolicy,
        max_memory_bytes: usize,
        max_exec_ms: u32,
        revision: i64,
    ) -> bool {
        let mut wmap = self.plugins.write().await;
        let Some(existing) = wmap.remove(&id) else {
            return false;
        };
        let updated = WasmPlugin {
            id: existing.id,
            name: existing.name.clone(),
            version: existing.version.clone(),
            description: existing.description.clone(),
            author: existing.author.clone(),
            enabled: existing.enabled,
            host_codes,
            failure_policy,
            max_memory_bytes: max_memory_bytes.clamp(64 * 1024, HARD_MAX_MEMORY_BYTES),
            max_exec_ms: max_exec_ms.clamp(1, HARD_MAX_EXEC_MS),
            sha256: existing.sha256.clone(),
            revision,
            engine: existing.engine.clone(),
            module: existing.module.clone(),
            counters: Arc::clone(&existing.counters),
        };
        wmap.insert(id, Arc::new(updated));
        true
    }

    /// Run all enabled plugins bound to `host_code` (in deterministic ID order)
    /// and return the strictest decision (`Block` short-circuits immediately).
    pub async fn run_request_for_site(
        &self,
        host_code: &str,
        method: &str,
        path: &str,
        client_ip: &str,
        host: &str,
    ) -> Option<PluginMatch> {
        let mut plugins: Vec<Arc<WasmPlugin>> = {
            let map = self.plugins.read().await;
            map.values()
                .filter(|p| p.enabled && p.applies_to_site(host_code))
                .cloned()
                .collect()
        };
        if plugins.is_empty() {
            return None;
        }
        plugins.sort_by_key(|p| p.id);
        let mut logged: Option<PluginMatch> = None;
        for plugin in plugins {
            let (action, err) = plugin.on_request_with_host(method, path, client_ip, host);
            match action {
                PluginAction::Block => {
                    error!(plugin = %plugin.name, %host_code, %path, "WASM plugin blocked request");
                    let detail = err.unwrap_or_else(|| {
                        format!(
                            "WASM plugin '{}' (rev {}, sha256:{}) blocked request",
                            plugin.name,
                            plugin.revision,
                            plugin.sha256.get(..12).unwrap_or(&plugin.sha256)
                        )
                    });
                    return Some(PluginMatch {
                        plugin_id: plugin.id,
                        plugin_name: plugin.name.clone(),
                        sha256: plugin.sha256.clone(),
                        action: PluginAction::Block,
                        detail,
                    });
                }
                PluginAction::Log if logged.is_none() => {
                    logged = Some(PluginMatch {
                        plugin_id: plugin.id,
                        plugin_name: plugin.name.clone(),
                        sha256: plugin.sha256.clone(),
                        action: PluginAction::Log,
                        detail: format!("WASM plugin '{}' flagged request (log)", plugin.name),
                    });
                }
                PluginAction::Allow | PluginAction::Log => {}
            }
        }
        logged
    }

    /// Run all enabled global/matching plugins' `on_request` and return the strictest decision.
    pub async fn run_request(&self, method: &str, path: &str, client_ip: &str) -> PluginAction {
        self.run_request_for_site("*", method, path, client_ip, "")
            .await
            .map_or(PluginAction::Allow, |m| m.action)
    }

    pub async fn list(&self) -> Vec<PluginInfo> {
        let mut items: Vec<PluginInfo> = self.plugins.read().await.values().map(|p| p.info()).collect();
        items.sort_by_key(|p| p.id);
        items
    }

    pub async fn get(&self, id: Uuid) -> Option<Arc<WasmPlugin>> {
        self.plugins.read().await.get(&id).cloned()
    }

    pub async fn enabled_count(&self) -> usize {
        self.plugins.read().await.values().filter(|p| p.enabled).count()
    }
}

impl Default for PluginManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal valid WASM module: `(module (func (export "on_request") (result i32) (i32.const 1)))`
    const WASM_BLOCK: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, // magic \0asm
        0x01, 0x00, 0x00, 0x00, // version 1
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // type section: () -> i32
        0x03, 0x02, 0x01, 0x00, // function section: func 0 -> type 0
        0x07, 0x0e, 0x01, 0x0a, b'o', b'n', b'_', b'r', b'e', b'q', b'u', b'e', b's', b't', 0x00,
        0x00, // export "on_request" -> func 0
        0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x01, 0x0b, // code: i32.const 1; end
    ];

    /// Minimal infinite-loop WASM module to prove fuel/epoch timeout isolation:
    /// `(module (func (export "on_request") (result i32) (loop $l (br $l)) (i32.const 0)))`
    const WASM_INFINITE_LOOP: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, // magic
        0x01, 0x00, 0x00, 0x00, // version 1
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // type () -> i32
        0x03, 0x02, 0x01, 0x00, // func 0
        0x07, 0x0e, 0x01, 0x0a, b'o', b'n', b'_', b'r', b'e', b'q', b'u', b'e', b's', b't', 0x00, 0x00, 0x0a, 0x0b,
        0x01, 0x09, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x41, 0x00, 0x0b,
    ];

    #[tokio::test]
    async fn site_bound_wasm_plugin_blocks_only_bound_site_and_stops_when_disabled() {
        let mgr = PluginManager::new();
        let id = Uuid::new_v4();
        mgr.load(LoadPluginParams {
            id,
            name: "site-blocker".to_owned(),
            version: "1.0.0".to_owned(),
            description: "blocks site-a".to_owned(),
            author: "ops".to_owned(),
            enabled: true,
            host_codes: vec!["site-a".to_owned()],
            failure_policy: PluginFailurePolicy::FailOpen,
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_exec_ms: DEFAULT_MAX_EXEC_MS,
            revision: 1,
            wasm_bytes: WASM_BLOCK,
        })
        .await
        .expect("loads valid wasm");

        let hit_a = mgr
            .run_request_for_site("site-a", "GET", "/test", "203.0.113.1", "a.example")
            .await;
        assert!(hit_a.is_some_and(|m| m.action == PluginAction::Block && m.plugin_id == id));

        let hit_b = mgr
            .run_request_for_site("site-b", "GET", "/test", "203.0.113.1", "b.example")
            .await;
        assert!(hit_b.is_none(), "unbound site must not be affected");

        assert!(mgr.set_enabled(id, false).await);
        assert!(
            mgr.run_request_for_site("site-a", "GET", "/test", "203.0.113.1", "a.example")
                .await
                .is_none(),
            "disabled plugin must stop blocking immediately"
        );
    }

    #[tokio::test]
    async fn runaway_wasm_plugin_respects_fail_open_and_fail_closed_policies() {
        let mgr = PluginManager::new();
        let id = Uuid::new_v4();
        mgr.load(LoadPluginParams {
            id,
            name: "loop-open".to_owned(),
            version: "1.0.0".to_owned(),
            description: "infinite loop".to_owned(),
            author: "ops".to_owned(),
            enabled: true,
            host_codes: vec!["site-a".to_owned()],
            failure_policy: PluginFailurePolicy::FailOpen,
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            max_exec_ms: 20,
            revision: 1,
            wasm_bytes: WASM_INFINITE_LOOP,
        })
        .await
        .expect("loads loop module");

        assert!(
            mgr.run_request_for_site("site-a", "GET", "/", "203.0.113.1", "a.example")
                .await
                .is_none(),
            "fail_open must allow after fuel/timeout interruption"
        );

        assert!(
            mgr.update_policy(
                id,
                vec!["site-a".to_owned()],
                PluginFailurePolicy::FailClosed,
                DEFAULT_MAX_MEMORY_BYTES,
                20,
                2
            )
            .await
        );
        let closed = mgr
            .run_request_for_site("site-a", "GET", "/", "203.0.113.1", "a.example")
            .await;
        assert!(
            closed.is_some_and(|m| m.action == PluginAction::Block && m.detail.contains("fail_closed")),
            "fail_closed must block when plugin exhausts fuel/timeout"
        );
    }
}
