//! Custom-rule Rhai scripts run inside a size-limited sandbox (ENG-11, MF-32).
//!
//! A condition script is evaluated on every request, so a script that asks the
//! interpreter for a huge value must fail with the sandbox's size-limit error
//! before the allocation happens, not after a gigabyte has been reserved. The
//! rule is a Block rule, so the failure makes it match (fail closed). This
//! binary installs a counting global allocator that records the largest single
//! allocation made while such a script is evaluated. While armed it also refuses
//! any single allocation above `HARD_CAP`, so a regression aborts the binary
//! with "memory allocation of N bytes failed" at once instead of exhausting the
//! runner.
//!
//! One `#[test]` only: the counter is process-wide, and a second test running in
//! parallel would pollute it.

#![allow(unsafe_code)]
#![allow(clippy::expect_used)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bytes::Bytes;
use waf_common::{HostConfig, RequestCtx};
use waf_engine::rules::engine::{CustomRulesEngine, from_db_rule};
use waf_storage::models::CustomRule as DbCustomRule;

/// While armed, a single allocation above this is refused.
const HARD_CAP: usize = 256 << 20;

static ARMED: AtomicBool = AtomicBool::new(false);
static LARGEST: AtomicUsize = AtomicUsize::new(0);

struct PeakAlloc;

impl PeakAlloc {
    /// Record an allocation of `size` bytes; `false` when it must be refused.
    fn admit(size: usize) -> bool {
        if !ARMED.load(Ordering::Relaxed) {
            return true;
        }
        LARGEST.fetch_max(size, Ordering::Relaxed);
        size <= HARD_CAP
    }
}

// SAFETY: every method forwards the caller's pointer and layout unchanged to
// `System`, which upholds the `GlobalAlloc` contract; the only additions are
// relaxed atomics, and refusing an allocation by returning null is permitted.
unsafe impl GlobalAlloc for PeakAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if !Self::admit(layout.size()) {
            return std::ptr::null_mut();
        }
        // SAFETY: `layout` comes from the caller, who guarantees it is valid and
        // non-zero-sized as `GlobalAlloc::alloc` requires.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if !Self::admit(layout.size()) {
            return std::ptr::null_mut();
        }
        // SAFETY: as for `alloc`; the caller guarantees `layout` is valid.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller guarantees `ptr` was allocated by this allocator
        // (that is, by `System`) with this same `layout`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if !Self::admit(new_size) {
            return std::ptr::null_mut();
        }
        // SAFETY: the caller guarantees `ptr` / `layout` describe a live block
        // from this allocator and that `new_size` is valid for `layout.align()`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: PeakAlloc = PeakAlloc;

fn ctx() -> RequestCtx {
    RequestCtx {
        req_id: "script-limits".into(),
        client_ip: std::net::IpAddr::from([198, 51, 100, 7]),
        client_port: 0,
        method: "GET".into(),
        host: "example.com".into(),
        port: 80,
        path: "/ping".into(),
        query: String::new(),
        headers: HashMap::new(),
        body_preview: Bytes::new(),
        content_length: 0,
        is_tls: false,
        host_config: Arc::new(HostConfig {
            code: "h1".into(),
            host: "example.com".into(),
            ..HostConfig::default()
        }),
        geo: None,
    }
}

fn script_row(script: &str) -> DbCustomRule {
    DbCustomRule {
        id: uuid::Uuid::nil(),
        host_code: "h1".into(),
        name: "huge-value".into(),
        description: None,
        priority: 1,
        enabled: true,
        condition_op: "and".into(),
        conditions: serde_json::Value::Null,
        action: "block".into(),
        action_status: 403,
        action_msg: None,
        script: Some(script.to_string()),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        version: 1,
        sort_order: 0,
    }
}

/// The largest single allocation a script evaluation may make: the sandbox's
/// 1 MiB string limit (a string padded to 900 000 bytes grows its buffer to
/// 1 MiB) plus slack, and below the 1.8 MB the refused concatenation below
/// would need; far below the gigabyte the other scripts ask for.
const ALLOCATION_BOUND: usize = 3 * 512 * 1024;

#[test]
fn huge_script_values_fail_before_allocating() {
    let ctx = ctx();
    for script in [
        // The audit's example: one native call asking for a gigabyte string.
        r"path.pad(1_000_000_000, 'x').len() > 0",
        r#"path.pad(1_000_000_000, "xy").len() > 0"#,
        r"[].pad(1_000_000_000, 0).len() > 0",
        r"blob(1_000_000_000).len() > 0",
        // `pad` grows `path` in place (900 000 bytes, under the limit); the
        // concatenation would double it and is refused before it allocates.
        r"path.pad(900_000, 'x') == () && (path + path).len() > 0",
    ] {
        let engine = CustomRulesEngine::new();
        engine.add_rule(from_db_rule(&script_row(script)).expect("the script compiles"));

        LARGEST.store(0, Ordering::Relaxed);
        ARMED.store(true, Ordering::Relaxed);
        let matched = engine.check(&ctx).is_some();
        ARMED.store(false, Ordering::Relaxed);
        let largest = LARGEST.load(Ordering::Relaxed);

        assert!(matched, "{script}: a Block script stopped by the sandbox fails closed");
        assert!(
            largest < ALLOCATION_BOUND,
            "{script}: largest allocation {largest} bytes, bound {ALLOCATION_BOUND}"
        );
    }
}
