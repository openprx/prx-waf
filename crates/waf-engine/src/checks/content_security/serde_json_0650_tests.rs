//! Regression tests for RUSTSEC-2026-0650 (`serde_json` before 1.0.157).
//!
//! The advisory's construction nests `$serde_json::private::RawValue` objects
//! whose string payload is a long run of `[`. The string-aware `nesting_depth`
//! pre-scan never sees those brackets, so a body of about 54 KiB passes the
//! 64 KiB size cap and the depth guard, and the parse then recurses past the
//! stack of a 2 MiB tokio worker. A stack overflow aborts the whole process,
//! so each case runs on a thread with exactly that stack: on a vulnerable
//! `serde_json` the test process aborts, on a fixed one the parse returns an
//! error and the caller sees an empty result.
//!
//! That parse is Lane 2's. The CRS JSON arguments now come from the
//! structured-body scanner, which does not use `serde_json` and keeps its
//! nesting on an explicit stack; the same payload is driven through it as
//! `WafEngine` feeds it, one 64 KiB body window at offset 0, to show that it
//! neither overflows the worker stack nor drops the body.

use crate::checks::body_processors::{BodyRoute, StructuredBodyScanner, StructuredWindow, Uninspectable};
use crate::checks::content_security::struct_extract::extract_body_fields;

const WORKER_STACK: usize = 2 * 1024 * 1024;

/// The advisory's payload: `layers` nested `RawValue` objects, each wrapping
/// `per` opening and closing brackets around the previous layer.
fn raw_value_payload(layers: usize, per: usize) -> Vec<u8> {
    let mut nested = "1".to_string();
    for _ in 0..layers {
        let text = format!("{}{nested}{}", "[".repeat(per), "]".repeat(per))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }
    nested.into_bytes()
}

/// What CRS gets from a JSON body: the structured-body scanner fed the body as
/// the engine's first body window, and the fail-closed condition the engine
/// would act on, if any.
fn crs_json_members(body: &[u8]) -> (StructuredWindow, Option<Uninspectable>) {
    let mut scanner = StructuredBodyScanner::new();
    let members = scanner.feed(Some("application/json"), body, 0);
    (members, scanner.take_unreported())
}

fn on_worker_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let handle = std::thread::Builder::new()
        .stack_size(WORKER_STACK)
        .spawn(f)
        .expect("spawn 2 MiB worker thread");
    handle.join().expect("worker thread must not panic")
}

#[test]
fn payload_passes_the_size_cap() {
    // Guards the test itself: if the builder drifts past the 64 KiB cap the
    // other tests would pass for the wrong reason. 64 KiB is also the
    // gateway's body window, so the CRS scanner gets the payload in one feed.
    for layers in [61, 68] {
        let body = raw_value_payload(layers, 126);
        assert!(body.len() <= 64 * 1024, "{layers} layers is {} bytes", body.len());
    }
}

#[test]
fn crs_json_processor_survives_nested_raw_value() {
    for layers in [61, 68] {
        let body = raw_value_payload(layers, 126);
        let (members, lost) = on_worker_stack(move || crs_json_members(&body));
        // The scanner reads the payload as what it is, an object with one
        // string member whose escapes it decodes once: the brackets stay text,
        // so the body is neither refused nor degraded, and CRS inspects the
        // member where the old `serde_json` parse failed and left CRS nothing.
        assert_eq!(members.route, BodyRoute::Json { sniffed: false });
        assert_eq!(lost, None, "{layers} layers: no fail-closed condition");
        let inner = String::from_utf8(raw_value_payload(layers - 1, 126)).unwrap_or_default();
        let value = format!("{}{inner}{}", "[".repeat(126), "]".repeat(126));
        assert_eq!(
            members.args,
            vec![("$serde_json::private::RawValue".to_string(), value)],
            "{layers} layers: the one member, decoded once"
        );
    }
}

#[test]
fn lane2_json_extraction_survives_nested_raw_value() {
    for layers in [61, 68] {
        let body = raw_value_payload(layers, 126);
        let leaves = on_worker_stack(move || extract_body_fields(&body, Some("application/json"), 64).len());
        assert_eq!(leaves, 0, "an unparsable body yields no leaves");
    }
}

/// Positive control: ordinary nested JSON of the same content type is parsed by
/// both paths, so the tests above reach the real parsers. `RawValue` is named
/// here on purpose: it only compiles with `serde_json/raw_value`, which is the
/// feature that makes the nested payload dangerous to Lane 2's parse, so
/// dropping the feature breaks the build instead of silently turning the
/// Lane 2 test vacuous.
#[test]
fn shallow_json_reaches_both_parsers_with_raw_value_enabled() {
    assert!(serde_json::value::RawValue::from_string("1".to_string()).is_ok());
    let body = br#"{"a":{"b":"x"}}"#;
    let (members, lost) = crs_json_members(body);
    assert_eq!(members.args, vec![("a.b".to_string(), "x".to_string())]);
    assert_eq!(lost, None);
    assert!(
        !extract_body_fields(body, Some("application/json"), 64).is_empty(),
        "Lane 2 must see the body"
    );
}
