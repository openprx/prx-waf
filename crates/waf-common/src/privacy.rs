//! Redaction of sensitive fields in stored and exported events (C04).
//!
//! `[privacy]` names the request headers and the query or body parameters
//! whose values never leave the WAF in an export, and optionally are never
//! stored, plus a client address truncation. The same [`Redactor`] runs at
//! export (always) and at storage (when `at_storage = true`). See
//! `docs/audit-export.md`.
//!
//! What it reaches:
//!
//! * a header map (`request_headers`, or any JSON object) — the value of a
//!   listed header or parameter name, at any depth, is replaced;
//! * a query string (`a=1&password=x`) — the value of a listed parameter;
//! * free text (`detail`) — `name=value`, `"name": "value"`, `"name": value`
//!   and `Name: value` (header lines) for every listed name, so a matched
//!   payload quoted in a detection message loses the secret but keeps the rest;
//! * a client address — truncated to the configured prefix.
//!
//! Names compare case-insensitively. Redaction cannot find a secret under a
//! name it was not told about; the default list covers the common ones.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// What a redacted value is replaced with.
pub const REDACTED: &str = "[REDACTED]";

fn default_headers() -> Vec<String> {
    [
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

fn default_params() -> Vec<String> {
    [
        "password",
        "passwd",
        "pwd",
        "pass",
        "secret",
        "client_secret",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "apikey",
        "session",
        "sessionid",
        "session_id",
        "jsessionid",
        "phpsessid",
        "otp",
        "totp_code",
        "credit_card",
        "card_number",
        "cvv",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

const fn default_ipv4_prefix() -> u8 {
    32
}

const fn default_ipv6_prefix() -> u8 {
    128
}

/// `[privacy]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacyConfig {
    /// Request and response headers whose values are redacted.
    #[serde(default = "default_headers")]
    pub redact_headers: Vec<String>,
    /// Query and body parameters (and JSON keys) whose values are redacted.
    #[serde(default = "default_params")]
    pub redact_params: Vec<String>,
    /// Client IPv4 addresses keep this many leading bits (`0..=32`); `32`
    /// keeps the whole address, `24` turns `203.0.113.77` into `203.0.113.0`.
    #[serde(default = "default_ipv4_prefix")]
    pub ipv4_prefix: u8,
    /// Client IPv6 addresses keep this many leading bits (`0..=128`).
    #[serde(default = "default_ipv6_prefix")]
    pub ipv6_prefix: u8,
    /// Also redact (and truncate) before events are written, so the database
    /// never holds the values. Off by default: an operator investigating an
    /// attack usually needs the full address, and deletion by client address
    /// only matches what was stored.
    #[serde(default)]
    pub at_storage: bool,
}

impl Default for PrivacyConfig {
    fn default() -> Self {
        Self {
            redact_headers: default_headers(),
            redact_params: default_params(),
            ipv4_prefix: default_ipv4_prefix(),
            ipv6_prefix: default_ipv6_prefix(),
            at_storage: false,
        }
    }
}

/// A name a list may hold: 1..=128 characters of letters, digits and
/// `-_.[]`.
fn valid_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '[' | ']'))
}

impl PrivacyConfig {
    /// Refuse an out-of-range prefix or an unusable name.
    pub fn validate(&self) -> Result<(), String> {
        if self.ipv4_prefix > 32 {
            return Err(format!(
                "[privacy] ipv4_prefix must be 0..=32, got {}",
                self.ipv4_prefix
            ));
        }
        if self.ipv6_prefix > 128 {
            return Err(format!(
                "[privacy] ipv6_prefix must be 0..=128, got {}",
                self.ipv6_prefix
            ));
        }
        for name in self.redact_headers.iter().chain(&self.redact_params) {
            if !valid_name(name) {
                return Err(format!(
                    "[privacy] '{name}' is not a header or parameter name (letters, digits and - _ . [ ])"
                ));
            }
        }
        Ok(())
    }
}

/// The compiled `[privacy]` policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redactor {
    /// Header and parameter names, lowercase, without duplicates.
    names: Vec<String>,
    /// Header names only, lowercase (the `Name: value` form in text).
    headers: Vec<String>,
    ipv4_prefix: u8,
    ipv6_prefix: u8,
    at_storage: bool,
}

impl Default for Redactor {
    fn default() -> Self {
        Self::new(&PrivacyConfig::default())
    }
}

/// Characters that end a value in `name=value` text.
const fn ends_value(c: char) -> bool {
    matches!(
        c,
        '&' | ';' | ',' | ' ' | '\t' | '\r' | '\n' | '"' | '\'' | '}' | ']' | ')' | '<' | '>'
    )
}

impl Redactor {
    #[must_use]
    pub fn new(config: &PrivacyConfig) -> Self {
        let mut headers: Vec<String> = config.redact_headers.iter().map(|h| h.to_ascii_lowercase()).collect();
        headers.sort();
        headers.dedup();
        let mut names: Vec<String> = headers
            .iter()
            .cloned()
            .chain(config.redact_params.iter().map(|p| p.to_ascii_lowercase()))
            .collect();
        names.sort();
        names.dedup();
        Self {
            names,
            headers,
            ipv4_prefix: config.ipv4_prefix.min(32),
            ipv6_prefix: config.ipv6_prefix.min(128),
            at_storage: config.at_storage,
        }
    }

    /// Whether events are redacted before they are written.
    #[must_use]
    pub const fn at_storage(&self) -> bool {
        self.at_storage
    }

    /// Whether client addresses are truncated.
    #[must_use]
    pub const fn truncates_ips(&self) -> bool {
        self.ipv4_prefix < 32 || self.ipv6_prefix < 128
    }

    /// The names redacted, lowercase, for the audit record of an export.
    #[must_use]
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// Whether `name` (a header, parameter or JSON key) is sensitive.
    #[must_use]
    pub fn is_sensitive(&self, name: &str) -> bool {
        let name = name.trim();
        self.names.iter().any(|n| n.eq_ignore_ascii_case(name))
    }

    /// A client address truncated to the configured prefix. Text that is not
    /// an address (or an `INET` with a mask) is returned with the mask kept
    /// off; text that does not parse at all is replaced, since it cannot be
    /// shown to be harmless.
    #[must_use]
    pub fn truncate_ip(&self, text: &str) -> String {
        let bare = text.trim().split('/').next().unwrap_or_default();
        match bare.parse::<IpAddr>() {
            Ok(ip) => self.mask(crate::net::canonicalize_client_ip(ip)).to_string(),
            Err(_) if bare.is_empty() => String::new(),
            Err(_) => REDACTED.to_owned(),
        }
    }

    fn mask(&self, ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                let keep = u32::from(self.ipv4_prefix);
                let mask = if keep == 0 { 0 } else { u32::MAX << (32 - keep) };
                IpAddr::V4(Ipv4Addr::from(bits & mask))
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                let keep = u32::from(self.ipv6_prefix);
                let mask = if keep == 0 { 0 } else { u128::MAX << (128 - keep) };
                IpAddr::V6(Ipv6Addr::from(bits & mask))
            }
        }
    }

    /// A query string with the values of sensitive parameters replaced. The
    /// rest is kept byte for byte (no re-encoding). A leading `?` is kept.
    #[must_use]
    pub fn redact_query(&self, query: &str) -> String {
        let (lead, body) = query.strip_prefix('?').map_or(("", query), |rest| ("?", rest));
        let mut out = String::with_capacity(query.len());
        out.push_str(lead);
        for (i, pair) in body.split('&').enumerate() {
            if i > 0 {
                out.push('&');
            }
            match pair.split_once('=') {
                Some((name, _)) if self.is_sensitive(&percent_decode_name(name)) => {
                    out.push_str(name);
                    out.push('=');
                    out.push_str(REDACTED);
                }
                _ => out.push_str(pair),
            }
        }
        out
    }

    /// A request path, with the query part (after `?`) redacted.
    #[must_use]
    pub fn redact_path(&self, path: &str) -> String {
        match path.split_once('?') {
            Some((p, q)) => format!("{p}?{}", self.redact_query(q)),
            None => path.to_owned(),
        }
    }

    /// Free text with the value after every sensitive name replaced, in the
    /// forms `name=value`, `"name": "value"`, `"name": value` and, for
    /// headers, `Name: value` up to the end of the line.
    #[must_use]
    pub fn redact_text(&self, text: &str) -> String {
        let lower = text.to_ascii_lowercase();
        // (start, end) byte ranges of values to replace.
        let mut spans: Vec<(usize, usize)> = Vec::new();
        for name in &self.names {
            let mut from = 0;
            while let Some(found) = lower.get(from..).and_then(|rest| rest.find(name.as_str())) {
                let start = from + found;
                let end = start + name.len();
                from = end;
                // A whole name: not preceded or followed by a name character.
                let before = lower.get(..start).and_then(|s| s.chars().next_back());
                if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
                    continue;
                }
                if let Some(span) = self.value_span(text, end, self.headers.contains(name)) {
                    spans.push(span);
                }
            }
        }
        if spans.is_empty() {
            return text.to_owned();
        }
        spans.sort_unstable();
        let mut out = String::with_capacity(text.len());
        let mut at = 0;
        for (start, end) in spans {
            if start < at {
                continue;
            }
            out.push_str(text.get(at..start).unwrap_or_default());
            out.push_str(REDACTED);
            at = end;
        }
        out.push_str(text.get(at..).unwrap_or_default());
        out
    }

    /// Where the value after a name that ends at byte `end` lies, if a value
    /// follows: `=v`, `": "v"`, `": v`, or (headers) `: v` to the line end.
    #[allow(clippy::unused_self)]
    fn value_span(&self, text: &str, end: usize, header: bool) -> Option<(usize, usize)> {
        let rest = text.get(end..)?;
        // A closing quote right after the name: a JSON key.
        let (rest, offset) = rest.strip_prefix('"').map_or((rest, 0), |r| (r, 1));
        let trimmed = rest.trim_start_matches([' ', '\t']);
        let mut at = end + offset + (rest.len() - trimmed.len());
        let sep = trimmed.chars().next()?;
        if sep != '=' && sep != ':' {
            return None;
        }
        at += 1;
        let after = text.get(at..)?;
        let value = after.trim_start_matches([' ', '\t']);
        at += after.len() - value.len();
        if let Some(quoted) = value.strip_prefix('"') {
            // A JSON string: up to the closing quote, minding escapes.
            let mut escaped = false;
            for (i, c) in quoted.char_indices() {
                match c {
                    '\\' if !escaped => escaped = true,
                    '"' if !escaped => return Some((at + 1, at + 1 + i)),
                    _ => escaped = false,
                }
            }
            return Some((at + 1, text.len()));
        }
        let len = if header && sep == ':' {
            value.find(['\r', '\n']).unwrap_or(value.len())
        } else {
            value.find(ends_value).unwrap_or(value.len())
        };
        (len > 0).then_some((at, at + len))
    }

    /// A JSON value with every sensitive key's value replaced, at any depth,
    /// and every string run through [`Self::redact_text`].
    pub fn redact_json(&self, value: &mut Value) {
        match value {
            Value::Object(map) => {
                for (key, v) in map.iter_mut() {
                    if self.is_sensitive(key) {
                        *v = Value::String(REDACTED.to_owned());
                    } else {
                        self.redact_json(v);
                    }
                }
            }
            Value::Array(items) => {
                // A header list as `[name, value]` pairs.
                if items.len() == 2
                    && let (Some(Value::String(name)), Some(Value::String(_))) = (items.first(), items.get(1))
                    && self.is_sensitive(name)
                {
                    if let Some(v) = items.get_mut(1) {
                        *v = Value::String(REDACTED.to_owned());
                    }
                    return;
                }
                for item in items {
                    self.redact_json(item);
                }
            }
            Value::String(s) => {
                let redacted = self.redact_text(s);
                if redacted != *s {
                    *s = redacted;
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

/// A parameter name with `%XX` escapes and `+` decoded, for comparison only.
fn percent_decode_name(name: &str) -> String {
    let bytes = name.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'%' => {
                let hex = bytes.get(i + 1..i + 3).and_then(|h| std::str::from_utf8(h).ok());
                if let Some(v) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    out.push(v);
                    i += 3;
                    continue;
                }
                out.push(b);
            }
            b'+' => out.push(b' '),
            _ => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use serde_json::json;

    use super::*;

    fn redactor() -> Redactor {
        Redactor::default()
    }

    #[test]
    fn query_values_of_listed_parameters_are_replaced_and_the_rest_kept() {
        let r = redactor();
        assert_eq!(
            r.redact_query("q=shoes&password=hunter2&page=2"),
            "q=shoes&password=[REDACTED]&page=2"
        );
        assert_eq!(r.redact_query("?Token=abc"), "?Token=[REDACTED]");
        assert_eq!(
            r.redact_query("pass%77ord=x"),
            "pass%77ord=[REDACTED]",
            "an encoded name"
        );
        assert_eq!(
            r.redact_query("passwords=x&q=%27"),
            "passwords=x&q=%27",
            "whole names only"
        );
        assert_eq!(r.redact_query(""), "");
        assert_eq!(r.redact_path("/login?user=a&pwd=b"), "/login?user=a&pwd=[REDACTED]");
        assert_eq!(r.redact_path("/plain"), "/plain");
    }

    #[test]
    fn text_loses_values_in_every_form_and_keeps_the_rest() {
        let r = redactor();
        assert_eq!(
            r.redact_text("SQLi in ARGS:q matched; password=s3cret&x=1"),
            "SQLi in ARGS:q matched; password=[REDACTED]&x=1"
        );
        assert_eq!(
            r.redact_text(r#"body {"user":"a","password":"p\"w","n":1}"#),
            r#"body {"user":"a","password":"[REDACTED]","n":1}"#
        );
        assert_eq!(r.redact_text(r#"{"api_key": 12345}"#), r#"{"api_key": [REDACTED]}"#);
        assert_eq!(
            r.redact_text("Cookie: sid=1; theme=dark\r\nHost: a"),
            "Cookie: [REDACTED]\r\nHost: a"
        );
        assert_eq!(
            r.redact_text("Authorization: Bearer eyJ.x.y"),
            "Authorization: [REDACTED]"
        );
        assert_eq!(r.redact_text("the token is missing"), "the token is missing");
        assert_eq!(r.redact_text("mytoken=abc"), "mytoken=abc", "whole names only");
    }

    #[test]
    fn json_keys_headers_and_header_pairs_are_replaced_at_any_depth() {
        let r = redactor();
        let mut v = json!({
            "headers": { "Cookie": "sid=1", "User-Agent": "curl", "Authorization": "Basic YQ==" },
            "pairs": [["set-cookie", "a=b"], ["accept", "*/*"]],
            "form": { "nested": { "Password": "x" } },
            "detail": "token=abc",
            "n": 3,
        });
        r.redact_json(&mut v);
        assert_eq!(v["headers"]["Cookie"], REDACTED);
        assert_eq!(v["headers"]["Authorization"], REDACTED);
        assert_eq!(v["headers"]["User-Agent"], "curl");
        assert_eq!(v["pairs"][0][1], REDACTED);
        assert_eq!(v["pairs"][1][1], "*/*");
        assert_eq!(v["form"]["nested"]["Password"], REDACTED);
        assert_eq!(v["detail"], "token=[REDACTED]");
        assert_eq!(v["n"], 3);
    }

    #[test]
    fn client_addresses_are_truncated_to_the_prefix() {
        let keep = redactor();
        assert!(!keep.truncates_ips());
        assert_eq!(keep.truncate_ip("203.0.113.77"), "203.0.113.77");
        let r = Redactor::new(&PrivacyConfig {
            ipv4_prefix: 24,
            ipv6_prefix: 48,
            ..PrivacyConfig::default()
        });
        assert!(r.truncates_ips());
        assert_eq!(r.truncate_ip("203.0.113.77"), "203.0.113.0");
        assert_eq!(r.truncate_ip("203.0.113.77/32"), "203.0.113.0", "an INET rendering");
        assert_eq!(r.truncate_ip("::ffff:203.0.113.77"), "203.0.113.0", "a mapped address");
        assert_eq!(r.truncate_ip("2001:db8:abcd:12::1"), "2001:db8:abcd::");
        assert_eq!(r.truncate_ip("not an ip"), REDACTED);
        let none = Redactor::new(&PrivacyConfig {
            ipv4_prefix: 0,
            ipv6_prefix: 0,
            ..PrivacyConfig::default()
        });
        assert_eq!(none.truncate_ip("203.0.113.77"), "0.0.0.0");
        assert_eq!(none.truncate_ip("2001:db8::1"), "::");
    }

    #[test]
    fn configuration_is_validated_and_names_compare_case_insensitively() {
        assert!(PrivacyConfig::default().validate().is_ok());
        let bad = PrivacyConfig {
            ipv4_prefix: 33,
            ..PrivacyConfig::default()
        };
        assert!(bad.validate().is_err());
        let bad = PrivacyConfig {
            redact_params: vec!["a b".into()],
            ..PrivacyConfig::default()
        };
        assert!(bad.validate().is_err());
        let r = Redactor::new(&PrivacyConfig {
            redact_headers: vec!["X-Secret".into()],
            redact_params: vec!["PIN".into()],
            ..PrivacyConfig::default()
        });
        assert!(r.is_sensitive("x-secret") && r.is_sensitive("pin") && !r.is_sensitive("cookie"));
        let parsed: PrivacyConfig = toml::from_str("ipv4_prefix = 24\nat_storage = true").unwrap_or_default();
        assert_eq!(parsed.ipv4_prefix, 24);
        assert!(parsed.at_storage);
        assert_eq!(parsed.redact_headers, default_headers());
    }
}
