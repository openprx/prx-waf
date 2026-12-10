//! The request `Content-Type` policy of CRS-920420 and CRS-920480 (B59).
//!
//! The media ranges of `[owasp] allowed_request_content_types` and of a
//! host's `defense_config.allowed_request_content_types`, the charset names
//! of `[owasp] allowed_request_content_type_charsets`, their shipped
//! defaults, their validation, and the matchers.
//!
//! # Media ranges
//!
//! | Entry | Matches |
//! |---|---|
//! | `type/subtype` | that media type |
//! | `type/*` | every media type of `type` with a subtype |
//! | `type/prefix*` | `type/prefix` and every subtype that starts with `prefix` (`application/grpc-web*`), as `[content_security.body] opaque_types` reads it |
//! | `type/*suffix` | every subtype that ends with `suffix` and has something before it (`application/*+json`) |
//! | `*/*` | every media type: the policy is off |
//!
//! An entry is lowercase: an RFC 9110 token, `/`, and a token with at most
//! one `*` at its start or its end. A media type is the request header's
//! value up to the first `;` or blank (upstream's capture `^[^;\s]+`),
//! compared ASCII case-insensitively.
//!
//! # Charsets
//!
//! A charset entry is a lowercase RFC 9110 token, compared ASCII
//! case-insensitively with the request's `charset` parameter.

use std::fmt;

/// The entry that switches the content-type policy off.
pub const ANY_MEDIA_TYPE: &str = "*/*";

/// Shipped default for `[owasp] allowed_request_content_types`.
///
/// The principle: the policy refuses the serialization formats the WAF
/// cannot read into — YAML, plist, AMF, Java serialization, msgpack, CBOR,
/// BSON and other unlisted types, where a payload would travel uninspected
/// to a deserializer — and lets ordinary uploads through. Media and archive
/// uploads are not what the policy is for, and their bodies are still read
/// as far as prx-waf can read them.
///
/// - Upstream CRS v4.25.0's six: urlencoded and multipart forms, `text/xml`,
///   `application/xml`, `application/soap+xml`, `application/json`.
/// - The families prx-waf's body processors parse: `application/*+json`,
///   `text/json`, `application/*+xml`, `multipart/related`.
/// - Types prx-waf inspects that upstream refuses: `text/plain` and
///   `application/octet-stream` (sniffed, read window by window),
///   `application/csp-report` (browser reports).
/// - gRPC, gRPC-Web and protobuf, so the policy does not refuse traffic the
///   body data limit forwards as opaque: `application/grpc`,
///   `application/grpc+*`, `application/grpc-web*`, `application/x-protobuf`.
/// - Media, fonts, documents, archives and line-delimited JSON:
///   `image/*`, `audio/*`, `video/*`, `font/*`, `application/wasm`,
///   `application/pdf`, `application/zip`, `application/gzip`,
///   `application/x-ndjson`, `application/x-sentry-envelope`.
pub const DEFAULT_ALLOWED_REQUEST_CONTENT_TYPES: [&str; 27] = [
    "application/x-www-form-urlencoded",
    "multipart/form-data",
    "multipart/related",
    "text/xml",
    "application/xml",
    "application/soap+xml",
    "application/*+xml",
    "application/json",
    "application/*+json",
    "text/json",
    "text/plain",
    "application/octet-stream",
    "application/csp-report",
    "application/grpc",
    "application/grpc+*",
    "application/grpc-web*",
    "application/x-protobuf",
    "image/*",
    "audio/*",
    "video/*",
    "font/*",
    "application/wasm",
    "application/pdf",
    "application/zip",
    "application/gzip",
    "application/x-ndjson",
    "application/x-sentry-envelope",
];

/// Shipped default for `[owasp] allowed_request_content_type_charsets`:
/// upstream CRS v4.25.0's four, plus `us-ascii` and the UTF-16 and UTF-32
/// names the structured-body scanner transcodes.
pub const DEFAULT_ALLOWED_REQUEST_CONTENT_TYPE_CHARSETS: [&str; 11] = [
    "utf-8",
    "iso-8859-1",
    "iso-8859-15",
    "windows-1252",
    "us-ascii",
    "utf-16",
    "utf-16le",
    "utf-16be",
    "utf-32",
    "utf-32le",
    "utf-32be",
];

/// Why a policy list is invalid. Carries no entry text, so it can be logged
/// or returned to a client without echoing a configured value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyListError {
    /// The list has no entry, which would refuse every request that names
    /// a media type or a charset.
    Empty,
    /// Entry `index` (counted from 0) is invalid for `reason`.
    Entry { index: usize, reason: &'static str },
}

impl fmt::Display for PolicyListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("must name at least one entry"),
            Self::Entry { index, reason } => write!(f, "entry {index} {reason}"),
        }
    }
}

/// `tchar` of RFC 9110 section 5.6.2, without `*`.
const fn is_token_byte(b: u8) -> bool {
    b.is_ascii_lowercase()
        || b.is_ascii_digit()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

/// A non-empty lowercase token without `*`.
fn is_token(part: &str) -> bool {
    !part.is_empty() && part.bytes().all(is_token_byte)
}

/// Why `entry` is not a media range, if it is not.
fn media_range_problem(entry: &str) -> Option<&'static str> {
    if entry.is_empty() {
        return Some("is empty");
    }
    if entry.bytes().any(|b| b.is_ascii_uppercase()) {
        return Some("is not lowercase");
    }
    if entry == ANY_MEDIA_TYPE {
        return None;
    }
    let valid = entry.split_once('/').is_some_and(|(kind, subtype)| {
        let subtype = match (subtype.strip_prefix('*'), subtype.strip_suffix('*')) {
            // `type/*`
            (Some(""), _) => return is_token(kind),
            (Some(suffix), _) => suffix,
            (None, Some(prefix)) => prefix,
            (None, None) => subtype,
        };
        is_token(kind) && is_token(subtype)
    });
    (!valid).then_some("is not type/subtype, type/*, type/prefix*, type/*suffix or */*")
}

/// Check a list of media ranges: at least one entry, each one valid.
pub fn check_media_ranges<S: AsRef<str>>(entries: &[S]) -> Result<(), PolicyListError> {
    if entries.is_empty() {
        return Err(PolicyListError::Empty);
    }
    entries
        .iter()
        .enumerate()
        .find_map(|(index, entry)| {
            media_range_problem(entry.as_ref()).map(|reason| PolicyListError::Entry { index, reason })
        })
        .map_or(Ok(()), Err)
}

/// Check a list of charset names: at least one entry, each a lowercase
/// token.
pub fn check_charsets<S: AsRef<str>>(entries: &[S]) -> Result<(), PolicyListError> {
    if entries.is_empty() {
        return Err(PolicyListError::Empty);
    }
    entries
        .iter()
        .enumerate()
        .find_map(|(index, entry)| {
            let entry = entry.as_ref();
            let reason = if entry.is_empty() {
                Some("is empty")
            } else if entry.bytes().any(|b| b.is_ascii_uppercase()) {
                Some("is not lowercase")
            } else if !is_token(entry) {
                Some("is not a charset name (an RFC 9110 token)")
            } else {
                None
            };
            reason.map(|reason| PolicyListError::Entry { index, reason })
        })
        .map_or(Ok(()), Err)
}

/// `haystack` starts with `prefix`, ASCII case-insensitively.
fn starts_with_ignore_case(haystack: &str, prefix: &str) -> bool {
    haystack
        .as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// `haystack` ends with `suffix`, ASCII case-insensitively.
fn ends_with_ignore_case(haystack: &str, suffix: &str) -> bool {
    haystack
        .len()
        .checked_sub(suffix.len())
        .and_then(|start| haystack.as_bytes().get(start..))
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix.as_bytes()))
}

/// Whether the media range `range` (a valid entry) matches `media`, a media
/// type without parameters. See the module documentation for the forms.
#[must_use]
pub fn media_range_matches(range: &str, media: &str) -> bool {
    if range == ANY_MEDIA_TYPE {
        return true;
    }
    let (Some((range_type, range_subtype)), Some((media_type, media_subtype))) =
        (range.split_once('/'), media.split_once('/'))
    else {
        return false;
    };
    if !range_type.eq_ignore_ascii_case(media_type) {
        return false;
    }
    if range_subtype == "*" {
        return !media_subtype.is_empty();
    }
    if let Some(suffix) = range_subtype.strip_prefix('*') {
        return media_subtype.len() > suffix.len() && ends_with_ignore_case(media_subtype, suffix);
    }
    if let Some(prefix) = range_subtype.strip_suffix('*') {
        return starts_with_ignore_case(media_subtype, prefix);
    }
    range_subtype.eq_ignore_ascii_case(media_subtype)
}

/// Whether `media` is on the list `ranges`. A list that holds `*/*` allows
/// every media type.
#[must_use]
pub fn media_type_allowed<S: AsRef<str>>(ranges: &[S], media: &str) -> bool {
    ranges.iter().any(|range| media_range_matches(range.as_ref(), media))
}

/// Whether `charset` is on the list `charsets`.
#[must_use]
pub fn charset_allowed<S: AsRef<str>>(charsets: &[S], charset: &str) -> bool {
    charsets
        .iter()
        .any(|allowed| allowed.as_ref().eq_ignore_ascii_case(charset))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_are_valid() {
        assert_eq!(check_media_ranges(&DEFAULT_ALLOWED_REQUEST_CONTENT_TYPES), Ok(()));
        assert_eq!(check_charsets(&DEFAULT_ALLOWED_REQUEST_CONTENT_TYPE_CHARSETS), Ok(()));
    }

    #[test]
    fn media_range_forms_match_as_documented() {
        let cases: [(&str, &str, bool); 24] = [
            ("application/json", "application/json", true),
            ("application/json", "Application/JSON", true),
            ("application/json", "application/json-seq", false),
            ("application/json", "application/jsonx", false),
            ("image/*", "image/png", true),
            ("image/*", "image/", false),
            ("image/*", "imagex/png", false),
            ("image/*", "image", false),
            ("application/*+json", "application/cloudevents+json", true),
            ("application/*+json", "application/+json", false),
            ("application/*+json", "application/json", false),
            ("application/*+json", "text/x+json", false),
            ("application/*+json", "application/x+JSON", true),
            ("application/grpc+*", "application/grpc+proto", true),
            ("application/grpc+*", "application/grpc", false),
            ("application/grpc-web*", "application/grpc-web", true),
            ("application/grpc-web*", "application/grpc-web-text", true),
            ("application/grpc-web*", "application/grpc-web+proto", true),
            ("application/grpc-web*", "application/grpc", false),
            ("*/*", "anything/at-all", true),
            ("*/*", "no-slash", true),
            ("text/plain", "text/plain\u{a0}", false),
            ("text/plain", "", false),
            ("multipart/form-data", "multipart/", false),
        ];
        for (range, media, expected) in cases {
            assert_eq!(media_range_matches(range, media), expected, "{range} vs {media:?}");
        }
    }

    #[test]
    fn the_default_list_reads_the_design_cases() {
        let allowed = |media: &str| media_type_allowed(&DEFAULT_ALLOWED_REQUEST_CONTENT_TYPES, media);
        for media in [
            "application/x-www-form-urlencoded",
            "multipart/form-data",
            "multipart/related",
            "application/soap+xml",
            "application/atom+xml",
            "application/merge-patch+json",
            "text/plain",
            "application/octet-stream",
            "application/csp-report",
            "application/grpc",
            "application/grpc+proto",
            "application/grpc-web",
            "application/grpc-web-text",
            "application/grpc-web+proto",
            "application/x-protobuf",
            "image/png",
            "image/svg+xml",
            "audio/mpeg",
            "video/mp4",
            "font/woff2",
            "application/wasm",
            "application/pdf",
            "application/zip",
            "application/gzip",
            "application/x-ndjson",
            "application/x-sentry-envelope",
        ] {
            assert!(allowed(media), "{media} must be allowed");
        }
        // The serialization formats the WAF cannot read into stay refused.
        for media in [
            "application/x-amf",
            "application/x-java-serialized-object",
            "application/yaml",
            "application/x-yaml",
            "text/yaml",
            "application/x-plist",
            "application/msgpack",
            "application/x-msgpack",
            "application/cbor",
            "application/bson",
            "multipart/mixed",
            "multipart/",
            "application",
            "*/*",
            "text/html",
        ] {
            assert!(!allowed(media), "{media} must be refused");
        }
    }

    #[test]
    fn invalid_media_ranges_are_named_by_index_and_reason() {
        let check = |entries: &[&str]| check_media_ranges(entries);
        assert_eq!(check(&[]), Err(PolicyListError::Empty));
        for (entry, reason) in [
            ("", "is empty"),
            ("Text/Plain", "is not lowercase"),
            ("text", "is not type/subtype, type/*, type/prefix*, type/*suffix or */*"),
            (
                "*/json",
                "is not type/subtype, type/*, type/prefix*, type/*suffix or */*",
            ),
            (
                "text/*plain*",
                "is not type/subtype, type/*, type/prefix*, type/*suffix or */*",
            ),
            (
                "text/plain; charset=utf-8",
                "is not type/subtype, type/*, type/prefix*, type/*suffix or */*",
            ),
            (
                "text/pl ain",
                "is not type/subtype, type/*, type/prefix*, type/*suffix or */*",
            ),
            (
                "text/a/b",
                "is not type/subtype, type/*, type/prefix*, type/*suffix or */*",
            ),
            (
                "text/**",
                "is not type/subtype, type/*, type/prefix*, type/*suffix or */*",
            ),
            (
                "/plain",
                "is not type/subtype, type/*, type/prefix*, type/*suffix or */*",
            ),
        ] {
            assert_eq!(
                check(&["text/plain", entry]),
                Err(PolicyListError::Entry { index: 1, reason }),
                "{entry:?}"
            );
        }
        for entry in [
            "*/*",
            "image/*",
            "application/*+json",
            "application/grpc-web*",
            "text/plain",
        ] {
            assert_eq!(check(&[entry]), Ok(()), "{entry}");
        }
        let message = PolicyListError::Entry {
            index: 2,
            reason: "is not lowercase",
        }
        .to_string();
        assert_eq!(message, "entry 2 is not lowercase");
    }

    #[test]
    fn charsets_are_lowercase_tokens_compared_without_case() {
        assert_eq!(check_charsets::<&str>(&[]), Err(PolicyListError::Empty));
        assert_eq!(
            check_charsets(&["utf-8", "UTF-8"]),
            Err(PolicyListError::Entry {
                index: 1,
                reason: "is not lowercase"
            })
        );
        assert_eq!(
            check_charsets(&["utf 8"]),
            Err(PolicyListError::Entry {
                index: 0,
                reason: "is not a charset name (an RFC 9110 token)"
            })
        );
        assert!(charset_allowed(
            &DEFAULT_ALLOWED_REQUEST_CONTENT_TYPE_CHARSETS,
            "UTF-16LE"
        ));
        assert!(!charset_allowed(
            &DEFAULT_ALLOWED_REQUEST_CONTENT_TYPE_CHARSETS,
            "utf-7"
        ));
        assert!(!charset_allowed(
            &DEFAULT_ALLOWED_REQUEST_CONTENT_TYPE_CHARSETS,
            "utf-80"
        ));
    }
}
