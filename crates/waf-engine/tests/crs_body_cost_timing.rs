//! CRS CPU time per MiB of request body, the figures the CRS body budget is
//! sized from (B56, `docs/dos-budget.md` §2.3): the default
//! `[owasp] body_deadline_ms_per_mib` and the paranoia factors
//! (`CRS_BODY_PARANOIA_FACTOR_TENTHS` in
//! `crates/waf-engine/src/checks/content_security/budget.rs`). A measurement,
//! not a gate: ignored by default, and meaningful only in a release build.
//! One command prints one table and the figures derived from it:
//!
//! ```text
//! CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
//!   cargo test --release -p waf-engine --test crs_body_cost_timing -- --ignored --nocapture
//! ```
//!
//! Each shape is a 1 MiB request body inspected as the gateway inspects it:
//! the header phase, then 64 KiB windows with the gateway's 4 KiB overlap, on
//! one state, with the shipped CRS, and with the Lane 1 detectors and Lane 2
//! off, at paranoia levels 1 to 4. The CPU time is the budget's own charge:
//! the thread CPU time of every body window's CRS evaluation, read from the
//! request's inspection state. It is divided by the text the CRS was handed,
//! which is the unit the budget's per-MiB allowance counts: the bytes it was
//! given, overlap included, and the text of every other reading of them (a
//! UTF-16 or UTF-32 body or field value transcoded, B61), each reading
//! counted. For a body read only as its bytes the two are the same. Each run inspects the body under the shipped keys and counts a
//! refusal; a refused run is measured again under a budget too large to be
//! reached. One window just below the 64 KiB floor, which the budget never
//! refuses, is timed too.
//!
//! Two core classes. The fast column runs in this process at the default
//! scheduling class, which macOS places on the performance cores while they
//! are free. The efficiency column runs in child processes started under
//! `taskpolicy -b` (background), which macOS confines to the efficiency
//! cores; it stands in for slower hardware. Where `taskpolicy` is missing
//! (Linux) the column is empty and the rate is sized from the fast column.
//! Everything runs at once: this process, single-threaded, measures every
//! level in turn, and one single-threaded child per paranoia level measures
//! that level, so the slower column finishes in about the same time.
//!
//! What the figures size:
//!
//! * The paranoia factor of level n: the costliest benign shape's median at
//!   level n over the same at level 1, fast column, rounded up to a tenth,
//!   and never below the factor of level n - 1: a level evaluates every rule
//!   of the levels below it, so a lower figure is noise. The shipped factors
//!   may sit above these figures for margin against run-to-run noise (levels
//!   3 and 4 ship 2.5), never below them.
//! * The rate: 1.5 times the costliest benign shape's slowest run at level 1,
//!   efficiency column, rounded up to 100 ms.
//!
//! The crafted shapes look for bodies that cost more per byte than benign
//! traffic. Several do, up to about four times the benign worst at level 1
//! and about three times at levels 2 to 4; they match no rule, so refusing
//! them is acceptable, and they do not size the budget.
//!
//! `CRS_COST_RUNS` (default 5) and `CRS_COST_EFFICIENCY_RUNS` (default 3)
//! set the runs per shape and level; `CRS_COST_EFFICIENCY=0` skips the
//! efficiency column.
#![allow(clippy::print_stdout)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Read as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use waf_common::config::load_config;
use waf_common::{
    DEFAULT_CRS_BODY_DEADLINE_MS, DEFAULT_CRS_BODY_DEADLINE_MS_PER_MIB, HostConfig, OwaspConfig, RequestCtx,
};
use waf_engine::checks::content_security::CRS_BODY_PARANOIA_FACTOR_TENTHS as SHIPPED_FACTOR_TENTHS;
use waf_engine::engine::BodyWindow;
use waf_engine::{RuntimeContentSecurityConfig, WafEngine, WafEngineConfig};
use waf_storage::Database;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type AnyError = Box<dyn std::error::Error>;

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;
const WINDOW: usize = 64 * KIB;
const OVERLAP: usize = 4 * KIB;
const LEVELS: [u8; 4] = [1, 2, 3, 4];
const LIMIT_RULE: &str = "CRS-LIMIT-001";

/// The environment variable that makes this test an efficiency-core child.
const CHILD_ROLE: &str = "CRS_COST_ROLE";
/// The paranoia level an efficiency-core child measures.
const CHILD_LEVEL: &str = "CRS_COST_LEVEL";
/// The test's own name, for the child's command line.
const TEST_NAME: &str = "crs_cpu_time_per_mib_of_body";
/// The prefix of a row the child prints for the parent.
const ROW: &str = "B56ROW";

const WORDS: [&str; 20] = [
    "Grüße",
    "aus",
    "München",
    "café",
    "naïve",
    "façade",
    "日本語",
    "テキスト",
    "中文",
    "内容",
    "Привет",
    "мир",
    "the",
    "quarterly",
    "report",
    "señor",
    "über",
    "straße",
    "résumé",
    "review",
];

const ASCII_WORDS: [&str; 16] = [
    "the",
    "quarterly",
    "report",
    "shows",
    "steady",
    "growth",
    "across",
    "all",
    "regions",
    "and",
    "the",
    "team",
    "agreed",
    "to",
    "review",
    "budgets",
];

const CJK: [&str; 8] = ["日本語", "テキスト", "中文", "内容", "東京", "検索", "漢字", "한국어"];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % 1_000_003).unwrap_or(0)
    }

    fn pick<'a>(&mut self, words: &[&'a str]) -> &'a str {
        let at = self.next() % words.len().max(1);
        words.get(at).copied().unwrap_or("x")
    }
}

/// About `len` bytes of words from `words`, joined by `sep`, cut on a
/// character boundary.
fn text(rng: &mut Rng, words: &[&str], sep: &str, len: usize) -> String {
    let mut out = String::with_capacity(len + 16);
    while out.len() < len {
        out.push_str(rng.pick(words));
        out.push_str(sep);
    }
    while out.len() > len || !out.is_char_boundary(out.len()) {
        out.pop();
    }
    out
}

/// `text` percent-encoded as a form value: unreserved bytes kept, a blank as
/// `+`, everything else `%XX`.
fn form_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 3);
    for byte in text.bytes() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(char::from(byte)),
            b' ' => out.push('+'),
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

/// `text` in UTF-16, little-endian or big-endian, after `mark`.
fn utf16(text: &str, little: bool, mark: &[u8]) -> Vec<u8> {
    let mut out = mark.to_vec();
    for unit in text.encode_utf16() {
        out.extend_from_slice(&if little { unit.to_le_bytes() } else { unit.to_be_bytes() });
    }
    out
}

/// Multipart text fields, each a `part_type` part whose value is
/// `value(rng)` in the bytes `encode` makes of it, to about `MIB` bytes.
fn multipart_encoded(
    rng: &mut Rng,
    part_type: &str,
    value: impl Fn(&mut Rng) -> String,
    encode: impl Fn(&str) -> Vec<u8>,
) -> Bytes {
    let mut body: Vec<u8> = Vec::with_capacity(MIB + 8 * KIB);
    let mut index = 0usize;
    while body.len() < MIB - 8 * KIB {
        let value = value(rng);
        body.extend_from_slice(
            format!(
                "------b56\r\nContent-Disposition: form-data; name=\"field{index}\"\r\nContent-Type: {part_type}\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(&encode(&value));
        body.extend_from_slice(b"\r\n");
        index += 1;
    }
    body.extend_from_slice(b"------b56--\r\n");
    Bytes::from(body)
}

/// One measured body shape.
struct Shape {
    name: &'static str,
    benign: bool,
    content_type: &'static str,
    body: Bytes,
}

const JSON: &str = "application/json";
const FORM: &str = "application/x-www-form-urlencoded";
const MULTIPART: &str = "multipart/form-data; boundary=----b56";
const XML: &str = "application/xml";
const TEXT: &str = "text/plain";
const JSON_UTF16LE: &str = "application/json; charset=utf-16le";
const JSON_UTF16: &str = "application/json; charset=utf-16";
const XML_UTF16LE: &str = "application/xml; charset=utf-16le";

/// JSON records whose `note` is `note(rng)`, to about `MIB` bytes.
fn json_records(rng: &mut Rng, mut note: impl FnMut(&mut Rng) -> String) -> String {
    let mut json = String::with_capacity(MIB + KIB);
    json.push_str("{\"items\":[");
    let mut index = 0usize;
    while json.len() < MIB - KIB {
        if index > 0 {
            json.push(',');
        }
        let note = note(rng);
        let _ = write!(
            json,
            "{{\"id\":{index},\"name\":\"user {index}\",\"email\":\"user{index}@example.com\",\"active\":true,\
             \"tags\":[\"alpha\",\"beta\"],\"note\":\"{note}\"}}"
        );
        index += 1;
    }
    json.push_str("]}");
    json
}

/// One JSON object `{"a": ...}` whose string is `piece` repeated, to about
/// `MIB` bytes.
fn json_one_string(piece: &str) -> String {
    let mut json = String::with_capacity(MIB + 16);
    json.push_str("{\"a\":\"");
    while json.len() + piece.len() < MIB - 8 {
        json.push_str(piece);
    }
    json.push_str("\"}");
    json
}

/// One JSON document with a title and one long string, `prefix` and then
/// `piece(rng)` repeated, to about `MIB` bytes.
fn json_document(rng: &mut Rng, prefix: &str, mut piece: impl FnMut(&mut Rng) -> String) -> String {
    let mut json = String::with_capacity(MIB + KIB);
    json.push_str(prefix);
    while json.len() < MIB - KIB {
        json.push_str(&piece(rng));
    }
    json.push_str("\"}");
    json
}

/// Multipart text fields whose values are `value(rng)`, to about `MIB` bytes.
fn multipart(rng: &mut Rng, value: impl Fn(&mut Rng) -> String) -> String {
    let mut body = String::with_capacity(MIB + KIB);
    let mut index = 0usize;
    while body.len() < MIB - KIB {
        let value = value(rng);
        let _ = write!(
            body,
            "------b56\r\nContent-Disposition: form-data; name=\"field{index}\"\r\n\r\n{value}\r\n"
        );
        index += 1;
    }
    body.push_str("------b56--\r\n");
    body
}

/// Form parameters whose values are `value(rng)`, to about `MIB` bytes.
fn form(rng: &mut Rng, value: impl Fn(&mut Rng) -> String) -> String {
    let mut form = String::with_capacity(MIB + KIB);
    let mut index = 0usize;
    while form.len() < MIB - KIB {
        let value = value(rng);
        let _ = write!(form, "{}field{index}={value}", if index == 0 { "" } else { "&" });
        index += 1;
    }
    form
}

fn shapes() -> Vec<Shape> {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut out = Vec::new();
    let mut add = |name: &'static str, benign: bool, content_type: &'static str, body: String| {
        out.push(Shape {
            name,
            benign,
            content_type,
            body: Bytes::from(body.into_bytes()),
        });
    };

    // ── Benign ──────────────────────────────────────────────────────────────
    let body = json_records(&mut rng, |rng| text(rng, &ASCII_WORDS, " ", 200));
    add("json-ascii", true, JSON, body);
    let body = json_records(&mut rng, |rng| text(rng, &WORDS, " ", 200));
    add("json-unicode-prose", true, JSON, body);
    let body = json_records(&mut rng, |rng| text(rng, &WORDS, " ", 4000));
    add("json-unicode-long-strings", true, JSON, body);
    // A CMS page: rich-text paragraphs of Unicode prose with a no-break space.
    let body = json_document(&mut rng, "{\"title\":\"Quartalsbericht\",\"content\":\"", |rng| {
        format!(
            "<p>{}.\u{a0}<strong>{}</strong>, <em>{}</em></p>",
            text(rng, &WORDS, " ", 300),
            text(rng, &WORDS, " ", 30),
            text(rng, &WORDS, " ", 20)
        )
    });
    add("json-cms-rich-text", true, JSON, body);
    let body = json_document(&mut rng, "{\"title\":\"Bericht\",\"body\":\"", |rng| {
        format!("{}. ", text(rng, &WORDS, " ", 120))
    });
    add("json-one-article", true, JSON, body);
    let body = json_records(&mut rng, |rng| {
        text(rng, &WORDS, " ", 400).replace(" aus ", "\u{a0}aus\u{a0}")
    });
    add("json-comments-nbsp", true, JSON, body);
    let body = form(&mut rng, |rng| form_encode(&text(rng, &ASCII_WORDS, " ", 1000)));
    add("form-ascii", true, FORM, body);
    let body = form(&mut rng, |rng| form_encode(&text(rng, &WORDS, " ", 1000)));
    add("form-unicode", true, FORM, body);
    let body = multipart(&mut rng, |rng| text(rng, &WORDS, " ", 4000));
    add("multipart-unicode-fields", true, MULTIPART, body);
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?><feed>");
    let mut index = 0usize;
    while xml.len() < MIB - KIB {
        let title = text(&mut rng, &WORDS, " ", 60);
        let summary = text(&mut rng, &WORDS, " ", 400);
        let _ = write!(
            xml,
            "<entry id=\"{index}\" lang=\"de\"><title>{title}</title><summary>{summary}</summary></entry>"
        );
        index += 1;
    }
    xml.push_str("</feed>");
    add("xml-unicode", true, XML, xml);
    add("text-ascii", true, TEXT, text(&mut rng, &ASCII_WORDS, " ", MIB));
    add("text-unicode-prose", true, TEXT, text(&mut rng, &WORDS, " ", MIB));

    // ── Crafted: bodies that cost more per byte, or try to ──────────────────
    let mut json = String::from("{");
    let mut index = 0usize;
    while json.len() < MIB - 16 {
        let _ = write!(json, "{}\"k{index}\":\"v\"", if index == 0 { "" } else { "," });
        index += 1;
    }
    json.push('}');
    add("json-many-short-members", false, JSON, json);
    let body = json_records(&mut rng, |rng| text(rng, &CJK, "", 200));
    add("json-cjk-no-blanks", false, JSON, body);
    let mut params = String::new();
    let mut index = 0usize;
    while params.len() < MIB - 16 {
        let _ = write!(params, "{}a{index}=1", if index == 0 { "" } else { "&" });
        index += 1;
    }
    add("form-many-short-params", false, FORM, params);
    let body = multipart(&mut rng, |_| "v".to_owned());
    add("multipart-many-tiny-parts", false, MULTIPART, body);
    let mut xml = String::from("<?xml version=\"1.0\"?><r>");
    let mut index = 0usize;
    while xml.len() < MIB - KIB {
        let _ = write!(xml, "<e a=\"1\" b=\"2\" c=\"3\" d=\"{index}\"/>");
        index += 1;
    }
    xml.push_str("</r>");
    add("xml-many-attributes", false, XML, xml);
    add("text-cjk-no-blanks", false, TEXT, text(&mut rng, &CJK, "", MIB));
    let punctuation: String = "'\"();<>-= ".chars().cycle().take(MIB).collect();
    add("text-punctuation", false, TEXT, punctuation);
    // Non-ASCII text next to the characters the CRS patterns key on, in
    // long parsed values: the costliest per byte found.
    add("json-one-string-lt-slash-e", false, JSON, json_one_string("</é>"));
    add("json-one-string-angle-cjk", false, JSON, json_one_string("<é>日<"));
    add("json-one-string-lt-e", false, JSON, json_one_string("<é"));
    let body = json_records(&mut rng, |_| "</é>".repeat(40));
    add("json-records-lt-slash-e", false, JSON, body);
    add("json-one-string-nbsp", false, JSON, json_one_string("\u{a0}"));
    let body = json_records(&mut rng, |_| "a\u{a0}".repeat(80));
    add("json-records-a-nbsp", false, JSON, body);
    let body = json_records(&mut rng, |_| "a\u{a0}b\u{2003}c\u{3000}".repeat(30));
    add("json-records-unicode-spaces", false, JSON, body);
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?><r>");
    while xml.len() < MIB - KIB {
        let _ = write!(xml, "<t>{}</t>", "\u{a0}".repeat(200));
    }
    xml.push_str("</r>");
    add("xml-nbsp-text", false, XML, xml);
    let body = json_records(&mut rng, |_| "١٢٣٤٥٦٧٨٩٠ ۱۲۳ ".repeat(10));
    add("json-records-unicode-digits", false, JSON, body);
    let body = json_records(&mut rng, |rng| text(rng, &CJK, "", 200));
    add("json-cjk-no-blanks", true, JSON, body);
    wide_shapes(&mut rng, &mut out);
    out
}

/// UTF-16 and UTF-32 bodies and multipart fields (B61): each reading the
/// CRS gets besides the bytes is text it reads, and the budget counts it.
fn wide_shapes(rng: &mut Rng, out: &mut Vec<Shape>) {
    let mut add = |name: &'static str, benign: bool, content_type: &'static str, body: Vec<u8>| {
        out.push(Shape {
            name,
            benign,
            content_type,
            body: Bytes::from(body),
        });
    };
    let bom = [0xFF_u8, 0xFE];
    // Whole bodies: a byte-order mark, or a `charset` that names the order
    // (one form) or does not (both forms, and the NUL-stripped mirror).
    let body = json_records(rng, |rng| text(rng, &ASCII_WORDS, " ", 200));
    add("u16-json-ascii", true, JSON, utf16(&body, true, &bom));
    let body = json_records(rng, |rng| text(rng, &WORDS, " ", 200));
    add("u16-json-unicode-prose", true, JSON, utf16(&body, true, &bom));
    let body = json_records(rng, |rng| text(rng, &CJK, " ", 200));
    add("u16-json-cjk-prose", true, JSON, utf16(&body, true, &bom));
    let body = json_records(rng, |rng| text(rng, &CJK, "", 200));
    add("u16-json-cjk-no-blanks", true, JSON, utf16(&body, true, &bom));
    let body = json_records(rng, |rng| text(rng, &CJK, " ", 200));
    add("u16le-json-cjk-prose", true, JSON_UTF16LE, utf16(&body, true, &[]));
    let body = json_records(rng, |rng| text(rng, &CJK, " ", 200));
    add(
        "u16-json-cjk-prose-two-forms",
        true,
        JSON_UTF16,
        utf16(&body, true, &[]),
    );
    let body = json_records(rng, |rng| text(rng, &ASCII_WORDS, " ", 200));
    add("u16-json-ascii-two-forms", true, JSON_UTF16, utf16(&body, true, &[]));
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-16\"?><feed>");
    let mut index = 0usize;
    while xml.len() < MIB / 2 {
        let title = text(rng, &WORDS, " ", 60);
        let summary = text(rng, &WORDS, " ", 400);
        let _ = write!(
            xml,
            "<entry id=\"{index}\" lang=\"de\"><title>{title}</title><summary>{summary}</summary></entry>"
        );
        index += 1;
    }
    xml.push_str("</feed>");
    add("u16-xml-unicode", true, XML, utf16(&xml, true, &bom));
    add("u16le-xml-unicode", true, XML_UTF16LE, utf16(&xml, true, &[]));
    // Multipart fields: a `charset` that names the order (one reading
    // besides the bytes) or does not (two).
    let le = |value: &str| utf16(value, true, &[]);
    let be = |value: &str| utf16(value, false, &[]);
    let cjk = |rng: &mut Rng| text(rng, &CJK, "", 2000);
    let prose = |rng: &mut Rng| text(rng, &WORDS, " ", 2000);
    let ascii = |rng: &mut Rng| text(rng, &ASCII_WORDS, " ", 2000);
    let body = multipart_encoded(rng, "text/plain; charset=utf-16le", cjk, le);
    add("u16-mp-le-cjk", true, MULTIPART, body.to_vec());
    let body = multipart_encoded(rng, "text/plain; charset=utf-16", cjk, le);
    add("u16-mp-bare-cjk-le", true, MULTIPART, body.to_vec());
    let body = multipart_encoded(rng, "text/plain; charset=utf-16", cjk, be);
    add("u16-mp-bare-cjk-be", true, MULTIPART, body.to_vec());
    let body = multipart_encoded(rng, "text/plain; charset=utf-16le", prose, le);
    add("u16-mp-le-prose", true, MULTIPART, body.to_vec());
    let body = multipart_encoded(rng, "text/plain; charset=utf-16", prose, be);
    add("u16-mp-bare-prose-be", true, MULTIPART, body.to_vec());
    let body = multipart_encoded(rng, "text/plain; charset=utf-16", ascii, be);
    add("u16-mp-bare-ascii-be", true, MULTIPART, body.to_vec());
    // Crafted: three readings besides the bytes (a UTF-16 mark on a value
    // whose `charset` is a bare `utf-32`), and the costliest bytes B61's
    // review found, U+FFFD in the bytes and CJK in both forms.
    let body = multipart_encoded(rng, "text/plain; charset=utf-32", cjk, |value| utf16(value, true, &bom));
    add("u32-mp-utf16-mark-cjk", false, MULTIPART, body.to_vec());
    let body = multipart_encoded(rng, "text/plain; charset=utf-16", |_| "\u{8080}".repeat(1000), le);
    add("u16-mp-bare-80-80", false, MULTIPART, body.to_vec());
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// An engine from the shipped `configs/default.toml`, Lane 2 off, with the
/// CRS body budget at `owasp`, on the real inspection clocks. The request
/// body data limit (`[content_security.body] max_data_bytes`) is off: it is a
/// bound of its own, and the CRS is measured over whole bodies of any size.
fn engine(owasp: OwaspConfig) -> Result<WafEngine, AnyError> {
    std::env::set_current_dir(repo_root())?;
    let mut cfg = load_config("configs/default.toml")?;
    cfg.content_security.enabled = false;
    cfg.content_security.body.max_data_bytes = 0;
    let content_security = RuntimeContentSecurityConfig::compile(&cfg.content_security)?;
    assert!(
        !content_security.lane1_cpu_clock.is_wall(),
        "the thread CPU clock must be readable"
    );
    let engine = WafEngine::new(
        Arc::new(Database::connect_lazy_for_tests()?),
        WafEngineConfig {
            content_security,
            owasp,
            ..WafEngineConfig::default()
        },
    );
    assert!(
        engine.owasp_check().rule_count() > 100,
        "the shipped CRS must be loaded"
    );
    Ok(engine)
}

/// The shipped host at paranoia level `level`, with the Lane 1 detectors
/// off: only the CRS is measured.
fn host(level: u8) -> Arc<HostConfig> {
    let mut host = HostConfig {
        code: "h1".into(),
        host: "example.com".into(),
        guard_status: true,
        ..HostConfig::default()
    };
    let defense = &mut host.defense_config;
    defense.bot = false;
    defense.sqli = false;
    defense.xss = false;
    defense.scan = false;
    defense.rce = false;
    defense.sensitive = false;
    defense.dir_traversal = false;
    defense.owasp_set = true;
    defense.owasp_paranoia = level;
    Arc::new(host)
}

fn request(shape: &Shape, level: u8, n: usize, length: usize) -> RequestCtx {
    let headers = HashMap::from([
        ("host".to_owned(), "example.com".to_owned()),
        (
            "user-agent".to_owned(),
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36".to_owned(),
        ),
        ("accept".to_owned(), "application/json, text/plain, */*".to_owned()),
        ("content-type".to_owned(), shape.content_type.to_owned()),
        ("content-length".to_owned(), length.to_string()),
    ]);
    let [_, high, mid, low] = u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes();
    RequestCtx {
        req_id: format!("b56t-{n}"),
        client_ip: IpAddr::from([10, high, mid, low]),
        client_port: 0,
        method: "POST".into(),
        host: "example.com".into(),
        port: 80,
        path: "/api/import".into(),
        query: String::new(),
        headers,
        body_preview: Bytes::new(),
        content_length: u64::try_from(length).unwrap_or(u64::MAX),
        is_tls: false,
        host_config: host(level),
        geo: None,
    }
}

/// One request's body, window by window as the gateway hands it over.
struct Inspected {
    /// CRS CPU time charged.
    spent: Duration,
    /// Text the CRS was handed: the bytes it was given, overlap included,
    /// and the text of their other readings.
    bytes: u64,
    /// Whether the budget refused the request.
    refused: bool,
    /// The first rule other than the budget that did not allow a window.
    blocked_by: Option<String>,
}

/// Inspect `body` as one request at paranoia level `level`. Every window is
/// inspected whatever an earlier one decided: this measures cost.
async fn inspect(engine: &WafEngine, shape: &Shape, body: &Bytes, level: u8, n: usize) -> Inspected {
    let mut state = engine.new_content_inspection_state();
    let mut ctx = request(shape, level, n, body.len());
    let header = engine.inspect_with_state(&mut ctx, &mut state).await;
    let mut blocked_by = (!header.is_allowed()).then(|| {
        header
            .result
            .as_ref()
            .and_then(|r| r.rule_id.clone())
            .unwrap_or_default()
    });
    let mut refused = false;
    let mut pos = 0usize;
    while pos < body.len() {
        let start = pos.saturating_sub(OVERLAP);
        let end = (pos + WINDOW).min(body.len());
        ctx.body_preview = body.slice(start..end);
        pos = end;
        let decision = engine
            .inspect_body_window(
                &mut ctx,
                &mut state,
                BodyWindow {
                    offset: u64::try_from(start).unwrap_or(u64::MAX),
                },
            )
            .await;
        if !decision.is_allowed() {
            let rule = decision
                .result
                .as_ref()
                .and_then(|r| r.rule_id.clone())
                .unwrap_or_default();
            if rule == LIMIT_RULE {
                refused = true;
            } else if blocked_by.is_none() {
                blocked_by = Some(rule);
            }
        }
    }
    Inspected {
        spent: state.crs_body_spent(),
        bytes: state.crs_body_text(),
        refused,
        blocked_by,
    }
}

/// Milliseconds per MiB of `bytes`.
fn per_mib(time: Duration, bytes: u64) -> f64 {
    #[allow(clippy::cast_precision_loss)]
    let mib = bytes as f64 / 1_048_576.0;
    time.as_secs_f64() * 1000.0 / mib
}

/// `(median, max)` of `values`.
fn spread(values: &mut [f64]) -> (f64, f64) {
    values.sort_by(f64::total_cmp);
    let median = values.get(values.len() / 2).copied().unwrap_or(f64::NAN);
    let max = values.last().copied().unwrap_or(f64::NAN);
    (median, max)
}

/// One shape at one paranoia level on one core class.
#[derive(Debug, Clone, Default)]
struct Cell {
    /// CPU ms per MiB, median and slowest run.
    median: f64,
    max: f64,
    /// CPU ms of one window just below the floor, slowest run.
    sub_floor_ms: f64,
    /// Runs the shipped keys refused.
    refused: usize,
    runs: usize,
    blocked_by: Option<String>,
}

/// Measure every shape at every level in `levels`, `runs` times each.
async fn measure(shapes: &[Shape], levels: &[u8], runs: usize) -> Result<Vec<(u8, usize, Cell)>, AnyError> {
    let shipped = engine(OwaspConfig::default())?;
    let unreachable = engine(OwaspConfig {
        body_deadline_ms: 10_000,
        body_deadline_ms_per_mib: 60_000,
        ..OwaspConfig::default()
    })?;
    let mut cells = Vec::new();
    let mut n = 0usize;
    for &level in levels {
        for (index, shape) in shapes.iter().enumerate() {
            let mut cell = Cell {
                runs,
                ..Cell::default()
            };
            let (mut cost, mut sub_floor) = (Vec::new(), Vec::new());
            for _ in 0..runs {
                n += 1;
                let mut run = inspect(&shipped, shape, &shape.body, level, n).await;
                if run.refused {
                    cell.refused += 1;
                    n += 1;
                    run = inspect(&unreachable, shape, &shape.body, level, n).await;
                    assert!(!run.refused, "{}: the unreachable budget refused", shape.name);
                }
                cost.push(per_mib(run.spent, run.bytes));
                cell.blocked_by = cell.blocked_by.or(run.blocked_by);
                n += 1;
                let small = shape.body.slice(..(WINDOW - 1).min(shape.body.len()));
                let run = inspect(&shipped, shape, &small, level, n).await;
                sub_floor.push(run.spent.as_secs_f64() * 1000.0);
            }
            (cell.median, cell.max) = spread(&mut cost);
            cell.sub_floor_ms = spread(&mut sub_floor).1;
            cells.push((level, index, cell));
        }
    }
    Ok(cells)
}

fn env_usize(key: &str, default: usize) -> usize {
    std::env::var(key)
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|&value| value > 0)
        .unwrap_or(default)
}

fn load_average() -> String {
    Command::new("sysctl").args(["-n", "vm.loadavg"]).output().map_or_else(
        |_| std::fs::read_to_string("/proc/loadavg").map_or_else(|_| "unknown".to_owned(), |t| t.trim().to_owned()),
        |out| String::from_utf8_lossy(&out.stdout).trim().to_owned(),
    )
}

/// Start the efficiency-core child for paranoia level `level`: this test,
/// under `taskpolicy -b`. Its standard output is read on a thread of its own
/// so the pipe never fills.
fn spawn_efficiency_child(level: u8) -> Option<(Child, std::thread::JoinHandle<String>)> {
    if std::env::var("CRS_COST_EFFICIENCY").is_ok_and(|value| value == "0") {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    let mut child = Command::new("taskpolicy")
        .arg("-b")
        .arg(exe)
        .args([TEST_NAME, "--exact", "--ignored", "--nocapture", "--test-threads=1"])
        .env(CHILD_ROLE, "efficiency")
        .env(CHILD_LEVEL, level.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stdout.read_to_string(&mut text);
        text
    });
    Some((child, reader))
}

/// The child's rows: `(level, shape index) -> cell`. A row may start part
/// way through a line: the test harness prints `test <name> ... ` without a
/// newline before the test's own first line.
fn parse_rows(text: &str) -> HashMap<(u8, usize), Cell> {
    let mut rows = HashMap::new();
    for line in text.lines() {
        let Some(start) = line.find(ROW) else {
            continue;
        };
        let fields: Vec<&str> = line.get(start..).unwrap_or_default().split('\t').collect();
        if let [ROW, level, index, median, max, sub_floor, refused, runs] = fields.as_slice()
            && let (Ok(level), Ok(index), Ok(median), Ok(max), Ok(sub_floor_ms), Ok(refused), Ok(runs)) = (
                level.parse(),
                index.parse(),
                median.parse(),
                max.parse(),
                sub_floor.parse(),
                refused.parse(),
                runs.parse(),
            )
        {
            rows.insert(
                (level, index),
                Cell {
                    median,
                    max,
                    sub_floor_ms,
                    refused,
                    runs,
                    blocked_by: None,
                },
            );
        }
    }
    rows
}

/// The costliest benign shape at `level` by `pick`, and its name.
fn benign_worst<'a>(
    shapes: &'a [Shape],
    cells: impl Iterator<Item = (u8, usize, &'a Cell)>,
    level: u8,
    pick: fn(&Cell) -> f64,
) -> (f64, &'a str) {
    cells
        .filter(|&(at, index, _)| at == level && shapes.get(index).is_some_and(|shape| shape.benign))
        .map(|(_, index, cell)| (pick(cell), shapes.get(index).map_or("?", |shape| shape.name)))
        .fold((0.0, "none"), |worst, next| if next.0 > worst.0 { next } else { worst })
}

/// `value` rounded up to a multiple of `step`; a value a rounding error
/// above a multiple stays on it.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn ceil_to(value: f64, step: f64) -> u64 {
    ((value / step - 1e-9).ceil() * step).round() as u64
}

#[tokio::test]
#[ignore = "a release-build measurement, run by hand"]
async fn crs_cpu_time_per_mib_of_body() -> TestResult {
    let shapes = shapes();
    if std::env::var(CHILD_ROLE).is_ok_and(|role| role == "efficiency") {
        let runs = env_usize("CRS_COST_EFFICIENCY_RUNS", 3);
        let level = std::env::var(CHILD_LEVEL)
            .ok()
            .and_then(|value| value.parse().ok())
            .ok_or("an efficiency child needs its level")?;
        for (level, index, cell) in measure(&shapes, &[level], runs).await? {
            println!(
                "{ROW}\t{level}\t{index}\t{:.1}\t{:.1}\t{:.1}\t{}\t{}",
                cell.median, cell.max, cell.sub_floor_ms, cell.refused, cell.runs
            );
        }
        return Ok(());
    }

    let cores = std::thread::available_parallelism().map_or(0, std::num::NonZero::get);
    let load_before = load_average();
    let children: Vec<_> = LEVELS
        .iter()
        .filter_map(|&level| spawn_efficiency_child(level))
        .collect();
    let fast = measure(&shapes, &LEVELS, env_usize("CRS_COST_RUNS", 5)).await?;
    let mut efficiency = HashMap::new();
    for (mut child, reader) in children {
        let status = child.wait()?;
        let text = reader.join().map_err(|_| "a child reader panicked")?;
        assert!(status.success(), "an efficiency-core child failed: {status}");
        efficiency.extend(parse_rows(&text));
    }

    println!(
        "\nCRS CPU ms per MiB of text read (body bytes and their other readings; median / slowest run); ms of one \
         window just under 64 KiB (slowest); \
         runs refused at the shipped keys ({DEFAULT_CRS_BODY_DEADLINE_MS} ms + \
         {DEFAULT_CRS_BODY_DEADLINE_MS_PER_MIB} ms/MiB, x {}). Fast: default scheduling. Efficiency: taskpolicy -b.\n",
        SHIPPED_FACTOR_TENTHS
            .map(|t| format!("{}.{}", t / 10, t % 10))
            .join("/")
    );
    println!(
        "| PL | class | shape | fast ms/MiB | efficiency ms/MiB | eff/fast | sub-64 KiB ms fast / eff | refused fast / eff | \
         blocked by |"
    );
    println!("|---|---|---|---|---|---|---|---|---|");
    for (level, index, cell) in &fast {
        let Some(shape) = shapes.get(*index) else {
            continue;
        };
        let slow = efficiency.get(&(*level, *index));
        let slow_cost = slow.map_or_else(|| "-".to_owned(), |c| format!("{:.0} / {:.0}", c.median, c.max));
        let ratio = slow.map_or_else(|| "-".to_owned(), |c| format!("{:.1}", c.median / cell.median));
        let slow_floor = slow.map_or_else(|| "-".to_owned(), |c| format!("{:.0}", c.sub_floor_ms));
        let slow_refused = slow.map_or_else(|| "-".to_owned(), |c| format!("{}/{}", c.refused, c.runs));
        println!(
            "| {level} | {} | {} | {:.0} / {:.0} | {slow_cost} | {ratio} | {:.0} / {slow_floor} | {}/{} / {slow_refused} | {} |",
            if shape.benign { "benign" } else { "crafted" },
            shape.name,
            cell.median,
            cell.max,
            cell.sub_floor_ms,
            cell.refused,
            cell.runs,
            cell.blocked_by.as_deref().unwrap_or("-"),
        );
    }

    let fast_cells = || fast.iter().map(|(level, index, cell)| (*level, *index, cell));
    let slow_cells = || efficiency.iter().map(|((level, index), cell)| (*level, *index, cell));
    let (fast_base, _) = benign_worst(&shapes, fast_cells(), 1, |c| c.median);
    let (slow_base, _) = benign_worst(&shapes, slow_cells(), 1, |c| c.median);
    println!("\nPer paranoia level, fast column (medians):");
    let mut factors = Vec::new();
    for level in LEVELS {
        let (benign, benign_shape) = benign_worst(&shapes, fast_cells(), level, |c| c.median);
        let crafted = fast_cells()
            .filter(|&(at, index, _)| at == level && shapes.get(index).is_some_and(|shape| !shape.benign))
            .map(|(_, index, cell)| (cell.median, shapes.get(index).map_or("?", |shape| shape.name)))
            .fold((0.0, "none"), |worst, next| if next.0 > worst.0 { next } else { worst });
        let measured = ceil_to(benign / fast_base * 10.0, 1.0);
        let factor = factors.last().map_or(measured, |&below: &u64| measured.max(below));
        factors.push(factor);
        let (slow_benign, _) = benign_worst(&shapes, slow_cells(), level, |c| c.median);
        let slow_ratio = if efficiency.is_empty() {
            "-".to_owned()
        } else {
            format!("{:.2}", slow_benign / slow_base)
        };
        println!(
            "  PL{level}: benign worst {benign:.0} ({benign_shape}), {:.2}x PL1; crafted worst {:.0} ({}), {:.1}x \
             benign; factor {:.1}, at least the level below's (measured {:.1}; efficiency column {slow_ratio}x \
             PL1); shipped {:.1}",
            benign / fast_base,
            crafted.0,
            crafted.1,
            crafted.0 / benign,
            f64::from(u32::try_from(factor).unwrap_or(u32::MAX)) / 10.0,
            f64::from(u32::try_from(measured).unwrap_or(u32::MAX)) / 10.0,
            f64::from(SHIPPED_FACTOR_TENTHS.get(usize::from(level) - 1).copied().unwrap_or(0)) / 10.0,
        );
    }
    let (slow_worst, slow_shape) = benign_worst(&shapes, slow_cells(), 1, |c| c.max);
    let (fast_worst, fast_shape) = benign_worst(&shapes, fast_cells(), 1, |c| c.max);
    let (worst, shape, column) = if efficiency.is_empty() {
        (fast_worst, fast_shape, "fast")
    } else {
        (slow_worst, slow_shape, "efficiency")
    };
    let rate = ceil_to(worst * 1.5, 100.0);
    println!(
        "\nRate: benign worst at PL1, {column} column, slowest run: {worst:.0} ms/MiB ({shape}); x 1.5 rounded up to \
         100 ms: {rate} ms/MiB; shipped {DEFAULT_CRS_BODY_DEADLINE_MS_PER_MIB}."
    );
    println!(
        "Factors (tenths): measured {factors:?}, shipped {SHIPPED_FACTOR_TENTHS:?}. Benign runs refused at the \
         shipped keys: fast {}, efficiency {}.",
        fast_cells()
            .filter(|&(_, index, _)| shapes.get(index).is_some_and(|shape| shape.benign))
            .map(|(_, _, cell)| cell.refused)
            .sum::<usize>(),
        slow_cells()
            .filter(|&(_, index, _)| shapes.get(index).is_some_and(|shape| shape.benign))
            .map(|(_, _, cell)| cell.refused)
            .sum::<usize>(),
    );
    println!(
        "Host: {cores} cores, load before {load_before}, after {}. Efficiency column: {}.",
        load_average(),
        if efficiency.is_empty() {
            "not run"
        } else {
            "one child per level under taskpolicy -b"
        }
    );
    Ok(())
}

/// A child's first row follows the test harness's `test <name> ... ` on the
/// same line; it must count like the others, or the first shape's
/// efficiency cell goes missing.
#[test]
fn a_row_after_the_harness_prefix_is_parsed() {
    let text = format!(
        "running 1 test\ntest {TEST_NAME} ... {ROW}\t1\t0\t800.0\t812.5\t40.0\t0\t3\n{ROW}\t1\t1\t4444.0\t5042.0\t342.0\t1\t3\nok\n"
    );
    let rows = parse_rows(&text);
    assert_eq!(rows.len(), 2);
    let first = rows
        .get(&(1, 0))
        .map(|cell| (cell.median, cell.max, cell.sub_floor_ms, cell.refused, cell.runs));
    assert_eq!(first, Some((800.0, 812.5, 40.0, 0, 3)));
    assert_eq!(rows.get(&(1, 1)).map(|cell| cell.refused), Some(1));
}
