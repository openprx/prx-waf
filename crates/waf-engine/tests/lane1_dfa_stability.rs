//! Lane 1 DFA stability test (B53 T1) and word-boundary guard (B53 T3).
//!
//! The `regex` crate runs a pattern on its lazy DFA only while the DFA can do
//! the work: a Unicode word boundary makes it quit at the first non-ASCII byte,
//! and a DFA that keeps filling and clearing its cache gives up after the third
//! clear. Either way the search falls back to the `PikeVM`, which is about a
//! hundred times slower, and an attacker chooses the input that makes it so.
//!
//! T1 rebuilds every Lane 1 regex (the detectors' `lane1_regexes()` tables)
//! as `regex`'s meta engine builds its lazy DFA: the same NFA configuration,
//! `MatchKind::All` for a set, the production cache capacity, the capacity
//! check on, and the give-up rule of three clears. Unicode word-boundary
//! support is switched off, so a pattern that still holds one fails to build.
//! It then searches the 64 KiB corpus of `support/lane1_corpus.rs` twice,
//! through one cache per regex as one worker thread would, the way production
//! searches each regex (`matches`, `is_match` or `find_at` from each match
//! start), and asserts that no search gives up and that no cache is cleared
//! three times, so the give-up rule is never even consulted.
//!
//! T3 asserts that no Lane 1 pattern holds a Unicode word-boundary assertion,
//! and that every ASCII one is on the allowlist below with its proof.

#![allow(clippy::print_stdout)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/lane1_corpus.rs"]
mod lane1_corpus;

use regex_automata::hybrid::{self, dfa::DFA};
use regex_automata::nfa::thompson::{self, NFA, WhichCaptures};
use regex_automata::util::syntax;
use regex_automata::{Input, MatchKind, PatternSet};
use waf_engine::checks::{DirTraversalCheck, RceCheck, SqlInjectionCheck, XssCheck};

use lane1_corpus::{dfa_corpus, literal_tokens};

/// The `regex` crate's default NFA size limit.
const NFA_SIZE_LIMIT: usize = 10 << 20;

/// ASCII word boundaries `(?-u:\b)` the rewrite uses (rule WB-4: both
/// neighbours fixed to ASCII characters, no `k` or `s` under `(?i)`), as
/// `(regex name, pattern index, proof)`. None is needed today.
const WB4_ALLOWLIST: &[(&str, usize, &str)] = &[];

/// One Lane 1 regex as the stability test sees it.
#[derive(Clone, Copy)]
struct Spec {
    name: &'static str,
    patterns: &'static [&'static str],
    set: bool,
    finds: bool,
    dfa_size_limit: usize,
}

/// Every regex the four detectors run, from their own tables.
fn lane1_regexes() -> Vec<Spec> {
    [
        SqlInjectionCheck::lane1_regexes(),
        XssCheck::lane1_regexes(),
        RceCheck::lane1_regexes(),
        DirTraversalCheck::lane1_regexes(),
    ]
    .into_iter()
    .flatten()
    .map(|r| Spec {
        name: r.name,
        patterns: r.patterns,
        set: r.set,
        finds: r.finds,
        dfa_size_limit: r.dfa_size_limit,
    })
    .collect()
}

/// The NFAs, forward and reverse, as the meta engine compiles them.
fn nfas(spec: &Spec) -> Result<(NFA, NFA), String> {
    let config = thompson::Config::new()
        .utf8(true)
        .shrink(false)
        .which_captures(WhichCaptures::None)
        .nfa_size_limit(Some(NFA_SIZE_LIMIT));
    let compile = |config: thompson::Config| {
        thompson::Compiler::new()
            .syntax(syntax::Config::new())
            .configure(config)
            .build_many(spec.patterns)
            .map_err(|e| format!("NFA: {e}"))
    };
    Ok((compile(config.clone())?, compile(config.reverse(true))?))
}

/// The forward and reverse lazy DFAs, as the meta engine configures them but
/// without heuristic Unicode word-boundary support.
fn dfas(spec: &Spec) -> Result<(DFA, DFA), String> {
    let (forward, reverse) = nfas(spec)?;
    let config = hybrid::dfa::Config::new()
        .match_kind(if spec.set {
            MatchKind::All
        } else {
            MatchKind::LeftmostFirst
        })
        .starts_for_each_pattern(true)
        .byte_classes(true)
        .unicode_word_boundary(false)
        .cache_capacity(spec.dfa_size_limit)
        .skip_cache_capacity_check(false)
        .minimum_cache_clear_count(Some(3))
        .minimum_bytes_per_state(Some(10));
    let forward = hybrid::dfa::Builder::new()
        .configure(config.clone())
        .build_from_nfa(forward)
        .map_err(|e| format!("forward lazy DFA: {e}"))?;
    let reverse = hybrid::dfa::Builder::new()
        .configure(config.match_kind(MatchKind::All).specialize_start_states(false))
        .build_from_nfa(reverse)
        .map_err(|e| format!("reverse lazy DFA: {e}"))?;
    Ok((forward, reverse))
}

/// What one regex did over the corpus.
#[derive(Default)]
struct Outcome {
    searches: usize,
    gave_up: Vec<String>,
    clears: (usize, usize),
    memory: (usize, usize),
}

/// Search `corpus` twice through one cache, the way production searches.
fn run(spec: &Spec, forward: DFA, reverse: DFA, corpus: &[(String, String)]) -> Outcome {
    let mut outcome = Outcome::default();
    if spec.finds {
        let re = hybrid::regex::Builder::new().build_from_dfas(forward, reverse);
        let mut cache = re.create_cache();
        for (name, text) in corpus.iter().chain(corpus) {
            // Every match start, restarting one char after each, as the
            // linear-time matchers enumerate them.
            let mut at = 0;
            while at <= text.len() {
                outcome.searches += 1;
                match re.try_search(&mut cache, &Input::new(text).range(at..)) {
                    Ok(Some(m)) => {
                        let step = text
                            .get(m.start()..)
                            .and_then(|s| s.chars().next())
                            .map_or(1, char::len_utf8);
                        at = m.start() + step;
                    }
                    Ok(None) => break,
                    Err(e) => {
                        outcome.gave_up.push(format!("{name} at {at}: {e}"));
                        break;
                    }
                }
            }
        }
        let (f, r) = cache.as_parts();
        outcome.clears = (f.clear_count(), r.clear_count());
        outcome.memory = (f.memory_usage(), r.memory_usage());
    } else {
        let mut cache = forward.create_cache();
        let mut patterns = PatternSet::new(forward.pattern_len());
        for (name, text) in corpus.iter().chain(corpus) {
            outcome.searches += 1;
            let result = if spec.set {
                patterns.clear();
                forward.try_which_overlapping_matches(&mut cache, &Input::new(text), &mut patterns)
            } else {
                forward
                    .try_search_fwd(&mut cache, &Input::new(text).earliest(true))
                    .map(|_| ())
            };
            if let Err(e) = result {
                outcome.gave_up.push(format!("{name}: {e}"));
            }
        }
        outcome.clears = (cache.clear_count(), 0);
        outcome.memory = (cache.memory_usage(), 0);
    }
    outcome
}

#[test]
fn every_lane1_regex_stays_on_the_lazy_dfa() {
    let specs = lane1_regexes();
    let per_detector = [
        SqlInjectionCheck::lane1_regexes(),
        XssCheck::lane1_regexes(),
        RceCheck::lane1_regexes(),
        DirTraversalCheck::lane1_regexes(),
    ]
    .map(|regexes| literal_tokens(regexes.iter().flat_map(|r| r.patterns.iter().copied())));
    let corpus = dfa_corpus(&per_detector);
    let bytes: usize = corpus.iter().map(|(_, text)| text.len()).sum();
    println!("corpus: {} inputs, {bytes} bytes, searched twice", corpus.len());
    println!(
        "{:28} {:>6} {:>9} {:>14} {:>16} result",
        "regex", "MiB", "searches", "clears f/r", "memory KiB f/r"
    );

    let mut failures = Vec::new();
    for spec in &specs {
        let (forward, reverse) = match dfas(spec) {
            Ok(dfas) => dfas,
            Err(e) => {
                println!("{:28} {:>6} build failed: {e}", spec.name, spec.dfa_size_limit >> 20);
                failures.push(format!("{}: does not build as a lazy DFA: {e}", spec.name));
                continue;
            }
        };
        let outcome = run(spec, forward, reverse, &corpus);
        let ok = outcome.gave_up.is_empty() && outcome.clears.0 < 3 && outcome.clears.1 < 3;
        println!(
            "{:28} {:>6} {:>9} {:>14} {:>16} {}",
            spec.name,
            spec.dfa_size_limit >> 20,
            outcome.searches,
            format!("{}/{}", outcome.clears.0, outcome.clears.1),
            format!("{}/{}", outcome.memory.0 >> 10, outcome.memory.1 >> 10),
            if ok { "ok" } else { "FAILED" }
        );
        if !outcome.gave_up.is_empty() {
            failures.push(format!(
                "{}: gave up {} times, first: {}",
                spec.name,
                outcome.gave_up.len(),
                outcome.gave_up.first().map_or("", String::as_str)
            ));
        }
        if outcome.clears.0 >= 3 || outcome.clears.1 >= 3 {
            failures.push(format!(
                "{}: cache cleared {}/{} times (forward/reverse)",
                spec.name, outcome.clears.0, outcome.clears.1
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "Lane 1 regexes off the lazy DFA:\n{}",
        failures.join("\n")
    );
}

#[test]
fn no_lane1_pattern_holds_a_unicode_word_boundary() {
    let mut failures = Vec::new();
    for spec in lane1_regexes() {
        for (index, pattern) in spec.patterns.iter().enumerate() {
            let single = Spec {
                patterns: std::slice::from_ref(pattern),
                ..spec
            };
            let (forward, _) = match nfas(&single) {
                Ok(nfas) => nfas,
                Err(e) => {
                    failures.push(format!("{} #{index}: {e}", spec.name));
                    continue;
                }
            };
            let looks = forward.look_set_any();
            if looks.contains_word_unicode() {
                failures.push(format!("{} #{index}: Unicode word boundary in {pattern:?}", spec.name));
            }
            let allowed = WB4_ALLOWLIST
                .iter()
                .any(|(name, at, _proof)| *name == spec.name && *at == index);
            if looks.contains_word_ascii() && !allowed {
                failures.push(format!(
                    "{} #{index}: ASCII word boundary not on the WB-4 allowlist in {pattern:?}",
                    spec.name
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "word boundaries in Lane 1 patterns:\n{}",
        failures.join("\n")
    );
}
