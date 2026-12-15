//! What installing a pack changes: rules added, removed and changed, by rule
//! id, wordlists changed, and the compiled counts before and after.
//!
//! A rule's identity is its `id`; its content is a SHA-256 over the rule's
//! YAML as parsed (keys in file order), so a reformatted file whose rules are
//! the same shows no change, and a rule whose value, operator, transforms,
//! severity or action changed does.

use std::collections::BTreeMap;

use serde::Serialize;
use sha2::{Digest as _, Sha256};

use super::archive::PackFiles;
use crate::checks::owasp::DATA_SUBDIR;

/// Most rule ids listed per group in a diff; the counts are always exact.
pub const MAX_LISTED: usize = 500;

/// Compiled counts of one pack.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct PackCounts {
    pub request_rules: usize,
    pub response_rules: usize,
    pub rejected: usize,
}

/// The difference between the pack in force and a candidate.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PackDiff {
    pub added_count: usize,
    pub removed_count: usize,
    pub changed_count: usize,
    /// Rule ids, at most [`MAX_LISTED`] each.
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
    /// Wordlists (`data/…`) added, removed or changed.
    pub data_changed: Vec<String>,
    pub current: PackCounts,
    pub candidate: PackCounts,
}

/// Rule id → content hash, and wordlist path → content hash, of a pack's
/// files. A rule file that does not parse contributes nothing here (the
/// staging compile reports it).
#[derive(Debug, Clone, Default)]
pub struct Fingerprints {
    rules: BTreeMap<String, String>,
    data: BTreeMap<String, String>,
}

impl Fingerprints {
    /// The fingerprints of `files` (relative path → bytes).
    #[must_use]
    pub fn of(files: &PackFiles) -> Self {
        let mut out = Self::default();
        for (path, bytes) in files {
            if path.starts_with(&format!("{DATA_SUBDIR}/")) {
                out.data.insert(path.clone(), hex::encode(Sha256::digest(bytes)));
            } else if !path.contains('/') && std::path::Path::new(path).extension().is_some_and(|e| e == "yaml") {
                out.add_rule_file(bytes);
            }
        }
        out
    }

    fn add_rule_file(&mut self, bytes: &[u8]) {
        let Ok(doc) = serde_yaml::from_slice::<serde_yaml::Value>(bytes) else {
            return;
        };
        let Some(rules) = doc.get("rules").and_then(serde_yaml::Value::as_sequence) else {
            return;
        };
        for rule in rules {
            let Some(id) = rule.get("id").and_then(serde_yaml::Value::as_str) else {
                continue;
            };
            let canonical = serde_json::to_string(rule).unwrap_or_else(|_| format!("{rule:?}"));
            self.rules
                .insert(id.to_owned(), hex::encode(Sha256::digest(canonical.as_bytes())));
        }
    }
}

/// The diff from `current` to `candidate`.
#[must_use]
pub fn diff(current: &Fingerprints, candidate: &Fingerprints, counts: (PackCounts, PackCounts)) -> PackDiff {
    let added: Vec<&String> = candidate
        .rules
        .keys()
        .filter(|id| !current.rules.contains_key(*id))
        .collect();
    let removed: Vec<&String> = current
        .rules
        .keys()
        .filter(|id| !candidate.rules.contains_key(*id))
        .collect();
    let changed: Vec<&String> = candidate
        .rules
        .iter()
        .filter(|(id, hash)| current.rules.get(*id).is_some_and(|h| h != *hash))
        .map(|(id, _)| id)
        .collect();
    let mut data_changed: Vec<String> = candidate
        .data
        .iter()
        .filter(|(path, hash)| current.data.get(*path) != Some(*hash))
        .map(|(path, _)| path.clone())
        .collect();
    data_changed.extend(
        current
            .data
            .keys()
            .filter(|p| !candidate.data.contains_key(*p))
            .cloned(),
    );
    data_changed.sort();
    let list = |ids: &[&String]| ids.iter().take(MAX_LISTED).map(|s| (*s).clone()).collect();
    PackDiff {
        added_count: added.len(),
        removed_count: removed.len(),
        changed_count: changed.len(),
        added: list(&added),
        removed: list(&removed),
        changed: list(&changed),
        data_changed,
        current: counts.0,
        candidate: counts.1,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn files(entries: &[(&str, &str)]) -> PackFiles {
        entries
            .iter()
            .map(|(p, b)| ((*p).to_owned(), b.as_bytes().to_vec()))
            .collect()
    }

    #[test]
    fn added_removed_changed_and_wordlists_are_reported() {
        let old = files(&[
            ("a.yaml", "rules:\n  - id: A\n    value: x\n  - id: B\n    value: y\n"),
            ("data/w.txt", "one\n"),
        ]);
        let new = files(&[
            // B changed, A reformatted only, C added; data/w.txt changed.
            (
                "a.yaml",
                "rules:\n- id: A\n  value: x\n- id: B\n  value: z\n- id: C\n  value: c\n",
            ),
            ("data/w.txt", "two\n"),
        ]);
        let d = diff(&Fingerprints::of(&old), &Fingerprints::of(&new), Default::default());
        assert_eq!(d.added, vec!["C".to_owned()]);
        assert_eq!(d.removed, Vec::<String>::new());
        assert_eq!(d.changed, vec!["B".to_owned()]);
        assert_eq!(d.data_changed, vec!["data/w.txt".to_owned()]);
        let back = diff(&Fingerprints::of(&new), &Fingerprints::of(&old), Default::default());
        assert_eq!(back.removed, vec!["C".to_owned()]);
        assert_eq!(back.removed_count, 1);
    }
}
