//! Path-template matching of a compiled spec (C02).
//!
//! The templates are kept in a trie of path segments. A request path is
//! matched segment by segment, a literal segment before a `{param}` one (the
//! OpenAPI rule that `/users/me` wins over `/users/{id}`), with backtracking
//! bounded by a visit budget.

use std::collections::HashMap;

/// Most segments a matched path may have.
pub const MAX_SEGMENTS: usize = 64;

/// Most trie nodes one match visits.
const MAX_VISITS: usize = 4096;

/// A template segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateSeg {
    Literal(String),
    /// `{name}`, the whole segment.
    Param(String),
    /// A segment with a parameter inside other text (`{id}.json`): matched
    /// as any one segment, its value not validated.
    Wildcard,
}

/// Split a template into its segments. The root is no segment; a trailing
/// `/` is dropped.
#[must_use]
pub fn template_segments(template: &str) -> Vec<TemplateSeg> {
    template
        .trim_end_matches('/')
        .split('/')
        .skip(1)
        .map(|seg| {
            if let Some(name) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}'))
                && !name.contains(['{', '}'])
            {
                TemplateSeg::Param(name.to_owned())
            } else if seg.contains('{') {
                TemplateSeg::Wildcard
            } else {
                TemplateSeg::Literal(seg.to_owned())
            }
        })
        .collect()
}

#[derive(Debug, Default, Clone)]
struct Node {
    literals: HashMap<String, usize>,
    param: Option<usize>,
    /// The path item ending here: its index in the spec's path list.
    path_item: Option<usize>,
}

/// A trie over every path template of a spec.
#[derive(Debug, Clone)]
pub struct PathMatcher {
    nodes: Vec<Node>,
}

impl Default for PathMatcher {
    fn default() -> Self {
        Self {
            nodes: vec![Node::default()],
        }
    }
}

/// A matched path item and the request segments its `{param}` segments took,
/// in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathMatch {
    pub path_item: usize,
    /// Index into the request segments of every parameter segment.
    pub param_positions: Vec<usize>,
}

impl PathMatcher {
    /// Add path item `index` under `segments`. Returns the index already
    /// there when two templates have the same shape.
    pub fn insert(&mut self, segments: &[TemplateSeg], index: usize) -> Option<usize> {
        let mut at = 0_usize;
        for seg in segments {
            let next_free = self.nodes.len();
            let node = self.nodes.get_mut(at)?;
            let next = match seg {
                TemplateSeg::Literal(text) => *node.literals.entry(text.clone()).or_insert(next_free),
                TemplateSeg::Param(_) | TemplateSeg::Wildcard => *node.param.get_or_insert(next_free),
            };
            if next == next_free {
                self.nodes.push(Node::default());
            }
            at = next;
        }
        let node = self.nodes.get_mut(at)?;
        if let Some(existing) = node.path_item {
            Some(existing)
        } else {
            node.path_item = Some(index);
            None
        }
    }

    /// Match the decoded request `segments`.
    #[must_use]
    pub fn find(&self, segments: &[&str]) -> Option<PathMatch> {
        if segments.len() > MAX_SEGMENTS {
            return None;
        }
        let mut positions = Vec::new();
        let mut visits = 0_usize;
        let item = self.walk(0, segments, 0, &mut positions, &mut visits)?;
        Some(PathMatch {
            path_item: item,
            param_positions: positions,
        })
    }

    fn walk(
        &self,
        at: usize,
        segments: &[&str],
        depth: usize,
        positions: &mut Vec<usize>,
        visits: &mut usize,
    ) -> Option<usize> {
        *visits += 1;
        if *visits > MAX_VISITS {
            return None;
        }
        let node = self.nodes.get(at)?;
        let Some((first, rest)) = segments.split_first() else {
            return node.path_item;
        };
        if let Some(next) = node.literals.get(*first)
            && let Some(found) = self.walk(*next, rest, depth + 1, positions, visits)
        {
            return Some(found);
        }
        if let Some(next) = node.param
            && !first.is_empty()
        {
            positions.push(depth);
            if let Some(found) = self.walk(next, rest, depth + 1, positions, visits) {
                return Some(found);
            }
            positions.pop();
        }
        None
    }
}

/// Split a raw request path into percent-decoded segments, a trailing `/`
/// dropped (`/a/b/` and `/a/b` are the same route).
#[must_use]
pub fn request_segments(path: &str) -> Vec<String> {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed
        .split('/')
        .skip(1)
        .take(MAX_SEGMENTS + 1)
        .map(|s| percent_decode(s, false))
        .collect()
}

/// Percent-decode `text`; with `plus_is_space`, `+` is a space (form
/// encoding). Invalid escapes are kept as they are; invalid UTF-8 is
/// replaced.
#[must_use]
pub fn percent_decode(text: &str, plus_is_space: bool) -> String {
    if !(text.contains('%') || (plus_is_space && text.contains('+'))) {
        return text.to_owned();
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'%' => {
                let hex = bytes.get(i + 1).zip(bytes.get(i + 2));
                if let Some((h, l)) = hex
                    && let (Some(h), Some(l)) = (hex_val(*h), hex_val(*l))
                {
                    out.push(h * 16 + l);
                    i += 3;
                    continue;
                }
                out.push(b);
            }
            b'+' if plus_is_space => out.push(b' '),
            _ => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matcher(templates: &[&str]) -> PathMatcher {
        let mut m = PathMatcher::default();
        for (i, t) in templates.iter().enumerate() {
            assert!(m.insert(&template_segments(t), i).is_none(), "{t}");
        }
        m
    }

    fn find(m: &PathMatcher, path: &str) -> Option<PathMatch> {
        let segs = request_segments(path);
        let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
        m.find(&refs)
    }

    #[test]
    fn literal_segments_win_over_parameters() {
        let m = matcher(&["/users/{id}", "/users/me", "/users/{id}/orders/{order}", "/"]);
        assert_eq!(find(&m, "/users/me").map(|x| x.path_item), Some(1));
        let hit = find(&m, "/users/42").expect("matches");
        assert_eq!(hit.path_item, 0);
        assert_eq!(hit.param_positions, vec![1]);
        let hit = find(&m, "/users/me/orders/7").expect("backtracks to the parameter");
        assert_eq!(hit.path_item, 2);
        assert_eq!(hit.param_positions, vec![1, 3]);
        assert_eq!(find(&m, "/").map(|x| x.path_item), Some(3));
        assert_eq!(find(&m, "/users/42/").map(|x| x.path_item), Some(0));
        assert!(find(&m, "/users").is_none());
        assert!(
            find(&m, "/users//orders/1").is_none(),
            "an empty segment is no parameter value"
        );
    }

    #[test]
    fn same_shaped_templates_are_reported() {
        let mut m = PathMatcher::default();
        assert!(m.insert(&template_segments("/a/{x}"), 0).is_none());
        assert_eq!(m.insert(&template_segments("/a/{y}"), 1), Some(0));
    }

    #[test]
    fn mixed_segments_are_wildcards() {
        assert_eq!(
            template_segments("/files/{name}.json"),
            vec![TemplateSeg::Literal("files".into()), TemplateSeg::Wildcard]
        );
    }

    #[test]
    fn decoding_handles_plus_and_bad_escapes() {
        assert_eq!(percent_decode("a%20b", false), "a b");
        assert_eq!(percent_decode("a+b", true), "a b");
        assert_eq!(percent_decode("a+b", false), "a+b");
        assert_eq!(percent_decode("100%", false), "100%");
        assert_eq!(percent_decode("%zz", false), "%zz");
        assert_eq!(request_segments("/a%2Fb/c"), vec!["a/b".to_owned(), "c".to_owned()]);
    }
}
