//! The request `Content-Type` policy of CRS-920420 and CRS-920480 (B59).
//!
//! CRS-920420 refuses a request whose media type is off the allowlist
//! (`[owasp] allowed_request_content_types`, or a host's
//! `defense_config.allowed_request_content_types`, which replaces it) or on
//! the denylist (`[owasp] refused_request_content_types`, for every host).
//! CRS-920480 refuses a `charset` off `[owasp]
//! allowed_request_content_type_charsets`. This module holds the lists'
//! shipped defaults, their validation and the matchers.
//!
//! # Media ranges
//!
//! | Entry | Matches |
//! |---|---|
//! | `type/subtype` | that media type |
//! | `type/*` | every media type of `type` with a subtype |
//! | `type/prefix*` | `type/prefix` and every subtype that starts with `prefix` (`application/grpc-web*`), as `[content_security.body] opaque_types` reads it |
//! | `type/*suffix` | every subtype that ends with `suffix` and has something before it (`application/*+yaml`) |
//! | `*/*` | every media type: on the allowlist, the allowlist is off |
//!
//! An entry is lowercase: an RFC 9110 token, `/`, and a token with at most
//! one `*` at its start or its end. A media type is the request header's
//! value up to the first `;` or blank (upstream's capture `^[^;\s]+`),
//! compared ASCII case-insensitively.
//!
//! # Charsets
//!
//! A charset entry is a lowercase RFC 9110 token, compared ASCII
//! case-insensitively with the request's `charset` parameter. The UTF-16 and
//! UTF-32 names are not entries: CRS-920480 allows them only where the
//! structured-body scanner transcodes them, for routed JSON and XML bodies.

use std::fmt;

/// The entry that matches every media type: on the allowlist, it switches
/// the allowlist off.
pub const ANY_MEDIA_TYPE: &str = "*/*";

/// Shipped default for `[owasp] allowed_request_content_types`: every type.
///
/// Upstream CRS refuses every type off its list of six; prx-waf refuses by
/// default only the types of
/// [`DEFAULT_REFUSED_REQUEST_CONTENT_TYPES`], so ordinary traffic (git, DAV,
/// archives, office documents, DNS over HTTPS and the like) is not refused.
/// Upstream parity is opt-in, globally or per host, by listing the types an
/// application takes.
pub const DEFAULT_ALLOWED_REQUEST_CONTENT_TYPES: [&str; 1] = [ANY_MEDIA_TYPE];

/// Shipped default for `[owasp] refused_request_content_types`.
///
/// The serialization formats the WAF cannot read into, where a payload
/// would travel uninspected to a deserializer. No type prx-waf reads, and no
/// opaque file type, is on it.
pub const DEFAULT_REFUSED_REQUEST_CONTENT_TYPES: [&str; 32] = [
    "application/yaml",                      // YAML: SnakeYAML and Jackson YAML (Spring), PyYAML, Psych
    "application/x-yaml",                    // YAML: Psych (Rails), PyYAML-based parsers
    "text/yaml",                             // YAML: Psych (Rails), PyYAML-based parsers
    "text/x-yaml",                           // YAML: PyYAML-based parsers
    "application/*+yaml",                    // YAML documents with the RFC 9512 +yaml suffix
    "application/x-java-serialized-object",  // Java serialization: Spring HTTP invoker, ObjectInputStream
    "application/x-hessian",                 // Hessian: Spring HessianServiceExporter
    "x-application/hessian",                 // Hessian: Caucho HessianServlet
    "application/x-amf",                     // AMF: BlazeDS, GraniteDS (Flex remoting)
    "application/msgpack",                   // MessagePack: msgpack decoders
    "application/x-msgpack",                 // MessagePack: msgpack decoders
    "application/vnd.msgpack",               // MessagePack: msgpack decoders
    "application/cbor",                      // CBOR: Jackson CBOR (Spring), cbor2
    "application/*+cbor",                    // CBOR documents with the RFC 8949 +cbor suffix
    "application/cbor-seq",                  // CBOR sequences: CBOR decoders
    "application/bson",                      // BSON: MongoDB BSON decoders
    "application/x-bson",                    // BSON: MongoDB BSON decoders
    "application/x-plist",                   // property lists: NSPropertyListSerialization, plistlib
    "application/x-bplist",                  // binary property lists: NSPropertyListSerialization, plistlib
    "application/x-apple-plist",             // property lists: NSPropertyListSerialization, plistlib
    "application/x-thrift",                  // Thrift: TServlet, THttpServer
    "application/vnd.apache.thrift.binary",  // Thrift binary protocol: TServlet, THttpServer
    "application/vnd.apache.thrift.compact", // Thrift compact protocol: TServlet, THttpServer
    "avro/binary",                           // Avro binary: Avro DatumReader
    "application/avro",                      // Avro: Avro DatumReader
    "application/x-python-serialize",        // Python pickle: Kombu (Celery) pickle serializer
    "application/python-pickle",             // Python pickle: pickle.loads
    "application/vnd.php.serialized",        // PHP serialization: unserialize() (Drupal Services)
    "application/x-php-serialized",          // PHP serialization: unserialize()
    "application/x-jackson-smile",           // Smile: Jackson Smile (Spring)
    "application/soap+msbin1",               // WCF binary XML: DataContractSerializer, NetDataContractSerializer
    "application/soap+msbinsession1",        // WCF binary XML: DataContractSerializer, NetDataContractSerializer
];

/// Shipped default for `[owasp] allowed_request_content_type_charsets`.
///
/// Upstream CRS v4.25.0's four and `us-ascii`, for every media type. The
/// UTF-16 and UTF-32 names are allowed by CRS-920480 itself where the
/// structured-body scanner transcodes them; [`check_charsets`] refuses them
/// and their aliases here.
pub const DEFAULT_ALLOWED_REQUEST_CONTENT_TYPE_CHARSETS: [&str; 5] =
    ["utf-8", "iso-8859-1", "iso-8859-15", "windows-1252", "us-ascii"];

/// The UTF-16, UTF-32, UCS-2 and UCS-4 charset names and their aliases.
///
/// Prefixes of the name in ASCII lowercase with `-`, `_` and `.` removed:
/// the canonical names and their `le`/`be` forms, the Python codec names
/// (`utf_16le`, `u16`), .NET's (`unicode`, `unicodeFFFE`), IANA's
/// (`ISO-10646-UCS-2`, `csUnicode`, `csUTF16LE`, `csUCS4`) and the `x-`
/// forms. prx-waf transcodes UTF-16 and UTF-32 only in a body routed to the
/// JSON scanner (all six names) or the XML scanner (the three UTF-16
/// names); a form, multipart or text body in one of them is read as bytes
/// while the origin may decode it, so the charset list, which applies to
/// every media type, may not name them.
const WIDE_CHARSET_PREFIXES: [&str; 14] = [
    "utf16",
    "utf32",
    "ucs2",
    "ucs4",
    "unicode",
    "xutf16",
    "xutf32",
    "u16",
    "u32",
    "csutf16",
    "csutf32",
    "csucs4",
    "csunicode",
    "iso10646ucs",
];

/// `name` starts with one of [`WIDE_CHARSET_PREFIXES`], compared ASCII
/// case-insensitively with `-`, `_` and `.` left out.
fn names_a_wide_charset(name: &str) -> bool {
    WIDE_CHARSET_PREFIXES.iter().any(|prefix| {
        let mut letters = name
            .bytes()
            .filter(|b| !matches!(b, b'-' | b'_' | b'.'))
            .map(|b| b.to_ascii_lowercase());
        prefix.bytes().all(|p| letters.next() == Some(p))
    })
}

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

/// Check a list of refused media ranges: each entry valid and not `*/*`,
/// which would refuse every request that names a media type. The list may
/// be empty.
pub fn check_refused_media_ranges<S: AsRef<str>>(entries: &[S]) -> Result<(), PolicyListError> {
    entries
        .iter()
        .enumerate()
        .find_map(|(index, entry)| {
            let entry = entry.as_ref();
            let reason = if entry == ANY_MEDIA_TYPE {
                Some("is */*, which would refuse every request that names a media type")
            } else {
                media_range_problem(entry)
            };
            reason.map(|reason| PolicyListError::Entry { index, reason })
        })
        .map_or(Ok(()), Err)
}

/// Check a list of charset names: at least one entry, each a lowercase
/// token and none of them UTF-16, UTF-32 or an alias of them
/// ([`WIDE_CHARSET_PREFIXES`]).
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
            } else if names_a_wide_charset(entry) {
                Some(
                    "names UTF-16 or UTF-32 or an alias of them (UCS-2, UCS-4, Unicode), which prx-waf reads \
                     only in JSON and XML bodies, where CRS-920480 allows them already",
                )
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

/// Whether `media` is on the list `ranges`. A list that holds `*/*` holds
/// every media type.
#[must_use]
pub fn media_type_listed<S: AsRef<str>>(ranges: &[S], media: &str) -> bool {
    ranges.iter().any(|range| media_range_matches(range.as_ref(), media))
}

/// Whether the policy lets `media` through: on `allowed` and not on
/// `refused`. The refused list wins.
#[must_use]
pub fn media_type_passes<S: AsRef<str>, R: AsRef<str>>(allowed: &[S], refused: &[R], media: &str) -> bool {
    media_type_listed(allowed, media) && !media_type_listed(refused, media)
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
        assert_eq!(
            check_refused_media_ranges(&DEFAULT_REFUSED_REQUEST_CONTENT_TYPES),
            Ok(())
        );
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

    /// Review F2: the default policy lets ordinary traffic through and
    /// refuses the serialization formats the WAF cannot read into, in every
    /// spelling the list names.
    #[test]
    fn the_default_lists_read_the_design_cases() {
        let passes = |media: &str| {
            media_type_passes(
                &DEFAULT_ALLOWED_REQUEST_CONTENT_TYPES,
                &DEFAULT_REFUSED_REQUEST_CONTENT_TYPES,
                media,
            )
        };
        for media in [
            "application/x-www-form-urlencoded",
            "multipart/form-data",
            "application/json",
            "application/json-seq",
            "application/merge-patch+json",
            "application/soap+xml",
            "application/atom+xml",
            "text/plain",
            "text/html",
            "text/csv",
            "text/markdown",
            "text/calendar",
            "text/vcard",
            "application/octet-stream",
            "application/x-git-upload-pack-request",
            "application/x-git-receive-pack-request",
            "application/x-tar",
            "application/x-gzip",
            "application/zstd",
            "application/x-7z-compressed",
            "application/vnd.rar",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/dns-message",
            "application/ocsp-request",
            "application/graphql",
            "application/grpc+proto",
            "application/x-protobuf",
            "image/png",
            "application/pdf",
            "application/x-foo",
            "application/yaml-like",
            "application/vnd.apache.thrift.json",
        ] {
            assert!(passes(media), "{media} must pass");
        }
        for media in [
            "application/yaml",
            "Application/X-YAML",
            "text/yaml",
            "text/x-yaml",
            "application/openapi+yaml",
            "application/x-java-serialized-object",
            "application/x-hessian",
            "x-application/hessian",
            "application/x-amf",
            "application/msgpack",
            "application/x-msgpack",
            "application/vnd.msgpack",
            "application/cbor",
            "application/cose+cbor",
            "application/cbor-seq",
            "application/bson",
            "application/x-plist",
            "application/x-bplist",
            "application/x-apple-plist",
            "application/x-thrift",
            "application/vnd.apache.thrift.binary",
            "avro/binary",
            "application/x-python-serialize",
            "application/vnd.php.serialized",
            "application/x-jackson-smile",
            "application/soap+msbin1",
            "Application/SOAP+MSBinSession1",
        ] {
            assert!(!passes(media), "{media} must be refused");
        }
        // An allowlist refuses what it does not name; the refused list wins.
        let parity = ["application/json", "application/x-yaml"];
        assert!(media_type_passes(
            &parity,
            &DEFAULT_REFUSED_REQUEST_CONTENT_TYPES,
            "application/json"
        ));
        assert!(!media_type_passes(
            &parity,
            &DEFAULT_REFUSED_REQUEST_CONTENT_TYPES,
            "text/plain"
        ));
        assert!(!media_type_passes(
            &parity,
            &DEFAULT_REFUSED_REQUEST_CONTENT_TYPES,
            "application/x-yaml"
        ));
        assert!(media_type_passes(&parity, &[] as &[&str], "application/x-yaml"));
    }

    /// The refused list may be empty, and may not hold `*/*`.
    #[test]
    fn the_refused_list_is_checked() {
        assert_eq!(check_refused_media_ranges::<&str>(&[]), Ok(()));
        assert_eq!(
            check_refused_media_ranges(&["application/x-yaml", "*/*"]),
            Err(PolicyListError::Entry {
                index: 1,
                reason: "is */*, which would refuse every request that names a media type"
            })
        );
        assert_eq!(
            check_refused_media_ranges(&["Application/X-YAML"]),
            Err(PolicyListError::Entry {
                index: 0,
                reason: "is not lowercase"
            })
        );
        assert_eq!(check_refused_media_ranges(&["application/*+yaml", "text/*"]), Ok(()));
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
        for wide in ["utf-16", "utf-16le", "utf-16be", "utf-32", "utf-32le", "utf-32be"] {
            assert_eq!(check_charsets(&["utf-8", wide]), Err(wide_charset_error(1)), "{wide}");
            assert!(!charset_allowed(&DEFAULT_ALLOWED_REQUEST_CONTENT_TYPE_CHARSETS, wide));
        }
        assert!(charset_allowed(
            &DEFAULT_ALLOWED_REQUEST_CONTENT_TYPE_CHARSETS,
            "US-ASCII"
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

    const fn wide_charset_error(index: usize) -> PolicyListError {
        PolicyListError::Entry {
            index,
            reason: "names UTF-16 or UTF-32 or an alias of them (UCS-2, UCS-4, Unicode), which prx-waf reads \
                     only in JSON and XML bodies, where CRS-920480 allows them already",
        }
    }

    /// Review R3-2: an alias of UTF-16 or UTF-32 that an origin decodes is
    /// refused like the six names, compared without case, `-`, `_` or `.`:
    /// Python codec names, .NET names, IANA names and `x-` forms. Other
    /// charsets stay valid.
    #[test]
    fn utf16_utf32_and_ucs_aliases_are_refused_in_the_charset_list() {
        for alias in [
            "utf16",
            "utf_16",
            "utf_16le",
            "utf-16-le",
            "utf.16",
            "utf16be",
            "utf32",
            "utf_32_be",
            "utf.32le",
            "ucs-2",
            "ucs2",
            "ucs-2le",
            "ucs-4",
            "ucs4",
            "unicode",
            "unicodefffe",
            "unicodefeff",
            "unicode-1-1",
            "x-utf-16le",
            "x-utf-32be",
            "x_utf16",
            "u16",
            "u32",
            "csunicode",
            "csutf16",
            "csutf32le",
            "csucs4",
            "iso-10646-ucs-2",
            "iso-10646-ucs-4",
        ] {
            assert_eq!(check_charsets(&["utf-8", alias]), Err(wide_charset_error(1)), "{alias}");
        }
        for name in [
            "utf-8",
            "utf8",
            "utf-7",
            "us-ascii",
            "iso-8859-1",
            "iso-8859-15",
            "windows-1252",
            "koi8-r",
            "shift_jis",
            "euc-jp",
            "gb18030",
            "big5",
            "x-user-defined",
            "u",
            "ucs",
        ] {
            assert_eq!(check_charsets(&[name]), Ok(()), "{name}");
        }
    }
}
