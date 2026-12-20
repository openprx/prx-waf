//! `prx-waf apply`, `diff` and `export` (C03): declarative configuration
//! over the admin API.
//!
//! The document is read from a file or a directory (every `*.yaml`, `*.yml`
//! and `*.json` directly in it, in name order, merged), `${env:NAME}` in a
//! string is replaced by that environment variable, and an API policy's
//! `spec_file` is read relative to the file that names it. The plan is
//! `waf_common::declarative::diff` against `GET /api/config/export`, and
//! every change is made through the object's own admin route, so it is
//! authorised, audited, applied and published like a change in the UI. A
//! change that needs a second person's approval is held, reported, and left
//! for the next run.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, anyhow, bail};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use waf_common::AppConfig;
use waf_common::declarative::{
    ALL_SITES, CODE_PREFIX, Change, ConfigDocument, DesiredState, Kind, LiveState, Op, Plan, SiteSpec, diff, site_of,
    site_ref,
};

use super::{JsonOrBytes, admin_call};

/// The reason every versioned write made by `apply` carries.
const REASON: &str = "prx-waf apply";

/// Largest configuration or OpenAPI file read.
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// An OpenAPI document an API policy names.
#[derive(Debug, Clone)]
pub struct SpecFile {
    pub text: String,
    pub base_path: Option<String>,
}

/// A document as read from disk, with the OpenAPI documents it names.
#[derive(Debug, Clone)]
pub struct Loaded {
    pub document: ConfigDocument,
    /// By site key.
    pub specs: HashMap<String, SpecFile>,
}

// ─── Loading ─────────────────────────────────────────────────────────────────

/// Read `path` (a file, or a directory of files).
///
/// # Errors
///
/// When a file cannot be read or parsed, names an unset variable, or the
/// files do not merge.
pub fn load(path: &Path) -> anyhow::Result<Loaded> {
    let files: Vec<PathBuf> = if path.is_dir() {
        let mut files: Vec<PathBuf> = std::fs::read_dir(path)
            .with_context(|| format!("cannot read {}", path.display()))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_file() && format_of(p).is_some())
            .collect();
        files.sort();
        if files.is_empty() {
            bail!("{} has no *.yaml, *.yml or *.json file", path.display());
        }
        files
    } else {
        vec![path.to_path_buf()]
    };
    let mut document = ConfigDocument::default();
    let mut specs = HashMap::new();
    for file in files {
        let (doc, file_specs) = load_file(&file)?;
        document.merge(doc).map_err(|e| anyhow!("{}: {e}", file.display()))?;
        for (site, spec) in file_specs {
            if specs.insert(site.clone(), spec).is_some() {
                bail!("site {site} names an OpenAPI document in more than one file");
            }
        }
    }
    Ok(Loaded { document, specs })
}

#[derive(Clone, Copy)]
enum Format {
    Json,
    Yaml,
}

fn format_of(path: &Path) -> Option<Format> {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("json") => Some(Format::Json),
        Some("yaml" | "yml") => Some(Format::Yaml),
        _ => None,
    }
}

fn read_text(path: &Path) -> anyhow::Result<String> {
    let size = std::fs::metadata(path)
        .with_context(|| format!("cannot read {}", path.display()))?
        .len();
    if size > MAX_FILE_BYTES {
        bail!("{} is larger than {MAX_FILE_BYTES} bytes", path.display());
    }
    std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))
}

fn load_file(path: &Path) -> anyhow::Result<(ConfigDocument, Vec<(String, SpecFile)>)> {
    let text = read_text(path)?;
    let mut value: Value = match format_of(path) {
        Some(Format::Json) => serde_json::from_str(&text).with_context(|| format!("{} is not JSON", path.display()))?,
        // A file without a known extension is read as YAML, a superset of
        // JSON.
        Some(Format::Yaml) | None => {
            serde_yaml::from_str(&text).with_context(|| format!("{} is not YAML", path.display()))?
        }
    };
    expand_env(&mut value, &|name| std::env::var(name).ok()).map_err(|e| anyhow!("{}: {e}", path.display()))?;
    let mut document: ConfigDocument =
        serde_json::from_value(value).with_context(|| format!("{} is not a prx-waf document", path.display()))?;
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let mut specs = Vec::new();
    for site in document.sites.iter_mut().flatten() {
        let key = site.key();
        let Some(api) = site.api_policy.as_mut() else {
            continue;
        };
        let Some(file) = api.spec_file.as_deref() else {
            continue;
        };
        let spec_path = base.join(file);
        let spec_text = read_text(&spec_path)?;
        let digest = sha256_hex(spec_text.as_bytes());
        if let Some(given) = api.spec_sha256.as_deref()
            && !given.eq_ignore_ascii_case(&digest)
        {
            bail!(
                "site {key}: spec_sha256 {given} is not the SHA-256 of {} ({digest})",
                spec_path.display()
            );
        }
        api.spec_sha256 = Some(digest);
        specs.push((
            key,
            SpecFile {
                text: spec_text,
                base_path: api.base_path.clone(),
            },
        ));
    }
    Ok((document, specs))
}

/// Replace `${env:NAME}` in every string of `value` with `lookup(NAME)`.
///
/// # Errors
///
/// When a variable is unset or a reference is not closed.
pub fn expand_env(value: &mut Value, lookup: &dyn Fn(&str) -> Option<String>) -> Result<(), String> {
    match value {
        Value::String(s) if s.contains("${env:") => {
            let mut out = String::with_capacity(s.len());
            let mut rest = s.as_str();
            while let Some(at) = rest.find("${env:") {
                out.push_str(rest.get(..at).unwrap_or_default());
                let after = rest.get(at + 6..).unwrap_or_default();
                let end = after
                    .find('}')
                    .ok_or_else(|| "a ${env:...} reference is not closed".to_owned())?;
                let name = after.get(..end).unwrap_or_default().trim();
                let resolved = lookup(name).ok_or_else(|| format!("environment variable {name} is not set"))?;
                out.push_str(&resolved);
                rest = after.get(end + 1..).unwrap_or_default();
            }
            out.push_str(rest);
            *s = out;
            Ok(())
        }
        Value::Array(items) => items.iter_mut().try_for_each(|v| expand_env(v, lookup)),
        Value::Object(map) => map.values_mut().try_for_each(|v| expand_env(v, lookup)),
        _ => Ok(()),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

// ─── Live state and the plan ─────────────────────────────────────────────────

fn fetch_live(config: &AppConfig) -> anyhow::Result<(LiveState, Value)> {
    let body = admin_call(config, "GET", "/api/config/export", None)?;
    let data = body.get("data").cloned().unwrap_or(Value::Null);
    let live = LiveState {
        objects: serde_json::from_value(data.get("objects").cloned().unwrap_or(Value::Null))
            .context("the admin API answered an export this build does not read")?,
        conflicts: serde_json::from_value(data.get("conflicts").cloned().unwrap_or_else(|| json!([])))
            .unwrap_or_default(),
        runtime_overrides: serde_json::from_value(data.get("runtime_overrides").cloned().unwrap_or_else(|| json!([])))
            .unwrap_or_default(),
    };
    Ok((live, data.get("document").cloned().unwrap_or(Value::Null)))
}

fn desired_of(document: &ConfigDocument) -> anyhow::Result<DesiredState> {
    let desired = DesiredState::from_document(document);
    let mut errors = desired.as_ref().err().cloned().unwrap_or_default();
    errors.extend(custom_rule_errors(document));
    match desired {
        Ok(desired) if errors.is_empty() => Ok(desired),
        _ => Err(anyhow!("the document is not valid:\n  {}", errors.join("\n  "))),
    }
}

/// Every custom rule of `document` that the admin API would refuse, checked
/// with the same validator before anything is written, so `apply` stops
/// before its first change rather than half way through. A rule without a
/// name is reported by [`DesiredState::from_document`] already.
fn custom_rule_errors(document: &ConfigDocument) -> Vec<String> {
    let Some(rules) = &document.custom_rules else {
        return Vec::new();
    };
    rules
        .iter()
        .filter(|rule| !rule.name.trim().is_empty())
        .filter_map(|rule| {
            let request = waf_storage::models::CreateCustomRule {
                host_code: rule.site.clone(),
                name: rule.name.clone(),
                description: rule.description.clone(),
                priority: Some(rule.priority),
                enabled: Some(rule.enabled),
                condition_op: Some(rule.condition_op.clone()),
                conditions: rule.conditions.clone(),
                action: Some(rule.action.clone()),
                action_status: Some(rule.action_status),
                action_msg: rule.action_msg.clone(),
                script: rule.script.clone().filter(|s| !s.trim().is_empty()),
            };
            waf_engine::rules::engine::validate_custom_rule(&request)
                .err()
                .map(|e| format!("custom_rule {}/{}: {e}", site_ref(&rule.site), rule.name.trim()))
        })
        .collect()
}

/// The plan as text, one line per change and a summary.
pub fn render_plan(plan: &Plan, prune: bool) -> String {
    let mut out = String::new();
    for conflict in &plan.conflicts {
        let _ = writeln!(out, "! {conflict}");
    }
    for ov in &plan.runtime_overrides {
        let _ = writeln!(out, "! pending_override {} {} ({})", ov.kind, ov.key, ov.reason);
    }
    for change in &plan.changes {
        let line = match change.op {
            Op::Create => format!("+ {} {}", change.kind, change.key),
            Op::Update => format!("~ {} {} ({})", change.kind, change.key, change.fields.join(", ")),
            Op::Delete if prune => format!("- {} {}", change.kind, change.key),
            Op::Delete => format!(
                "? {} {} (live, not declared; --prune deletes it)",
                change.kind, change.key
            ),
        };
        let _ = writeln!(out, "{line}");
    }
    let s = plan.summary();
    let _ = writeln!(
        out,
        "{} to create, {} to change, {} {}, {} unchanged{}{}",
        s.create,
        s.update,
        s.delete,
        if prune { "to delete" } else { "not declared" },
        s.unchanged,
        if plan.conflicts.is_empty() {
            String::new()
        } else {
            format!(", {} conflicting keys", plan.conflicts.len())
        },
        if plan.runtime_overrides.is_empty() {
            String::new()
        } else {
            format!(", {} pending runtime overrides", plan.runtime_overrides.len())
        }
    );
    out
}

/// `prx-waf diff -f`: answers whether the live state is the desired one.
pub fn run_diff(config: &AppConfig, path: &Path, format: &str, prune: bool) -> anyhow::Result<bool> {
    let loaded = load(path)?;
    let desired = desired_of(&loaded.document)?;
    let (live, _) = fetch_live(config)?;
    let plan = diff(&desired, &live);
    if format.trim().eq_ignore_ascii_case("json") {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({ "summary": plan.summary(), "plan": plan }))?
        );
    } else {
        print!("{}", render_plan(&plan, prune));
    }
    Ok(plan.in_sync())
}

/// `prx-waf export`.
pub fn run_export(config: &AppConfig, format: &str) -> anyhow::Result<()> {
    let (_, document) = fetch_live(config)?;
    if format.trim().eq_ignore_ascii_case("json") {
        println!("{}", serde_json::to_string_pretty(&document)?);
    } else {
        print!("{}", serde_yaml::to_string(&document)?);
    }
    Ok(())
}

// ─── Apply ───────────────────────────────────────────────────────────────────

/// Options of `prx-waf apply`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy)]
pub struct ApplyOptions {
    pub prune: bool,
    pub dry_run: bool,
    /// Write the rate limits of every site whose document carries a secret
    /// in clear, even when the masked comparison shows no change: the way to
    /// rotate a secret.
    pub rewrite_secrets: bool,
}

/// What one write did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Done,
    /// Held for a second person's approval.
    Held,
    /// Nothing to send (the object already matches).
    Skipped,
}

/// `prx-waf apply -f`.
pub fn run_apply(config: &AppConfig, path: &Path, options: ApplyOptions) -> anyhow::Result<()> {
    let loaded = load(path)?;
    let desired = desired_of(&loaded.document)?;
    let (live, _) = fetch_live(config)?;
    let mut plan = diff(&desired, &live);
    if options.rewrite_secrets {
        add_secret_rewrites(&mut plan, &loaded.document, &live);
    }
    print!("{}", render_plan(&plan, options.prune));
    if !plan.conflicts.is_empty() {
        bail!("live keys are ambiguous; resolve the duplicates listed above (marked !) before applying");
    }
    if options.dry_run {
        println!("dry run: nothing was changed");
        return Ok(());
    }
    let mut applier = Applier::new(config, &loaded, &live);
    let mut held = 0usize;
    let mut done = 0usize;
    for change in &plan.changes {
        if change.op == Op::Delete && !options.prune {
            continue;
        }
        let outcome = applier
            .apply(change)
            .with_context(|| format!("{} {} {}: stopped here", op_name(change.op), change.kind, change.key))?;
        match outcome {
            Outcome::Done => {
                done += 1;
                println!("  {} {} {}", op_name(change.op), change.kind, change.key);
            }
            Outcome::Held => {
                held += 1;
                println!(
                    "  held for approval: {} {} {} (approve it, then run apply again)",
                    op_name(change.op),
                    change.kind,
                    change.key
                );
            }
            Outcome::Skipped => {}
        }
    }
    // Converged? Read the live state again.
    let (after, _) = fetch_live(config)?;
    let remaining = diff(&desired, &after);
    let pending = remaining
        .changes
        .iter()
        .filter(|c| c.op != Op::Delete || options.prune)
        .count();
    println!(
        "applied {done} changes, {held} held for approval, {pending} still pending, {} runtime overrides",
        remaining.runtime_overrides.len()
    );
    if !remaining.runtime_overrides.is_empty() {
        print!("{}", render_plan(&remaining, options.prune));
        bail!(
            "persisted configuration is shadowed by {} runtime override(s) (not deployed at runtime)",
            remaining.runtime_overrides.len()
        );
    }
    if pending > 0 && held == 0 {
        print!("{}", render_plan(&remaining, options.prune));
        bail!("the live state did not converge on the document; see the changes above");
    }
    if pending == 0 {
        let summary = plan.summary();
        let body = json!({
            "document": loaded.document.redacted(),
            "prune": options.prune,
            "summary": { "create": summary.create, "update": summary.update, "delete": if options.prune { summary.delete } else { 0 }, "unchanged": summary.unchanged, "applied": done },
        });
        let answer = admin_call(config, "POST", "/api/config/revisions", Some(JsonOrBytes::Json(&body)))?;
        let id = answer.pointer("/data/id").and_then(Value::as_i64).unwrap_or_default();
        if answer.pointer("/data/unchanged").and_then(Value::as_bool) == Some(true) {
            println!("configuration revision {id} is still in force");
        } else {
            println!("recorded as configuration revision {id}");
        }
    }
    Ok(())
}

const fn op_name(op: Op) -> &'static str {
    match op {
        Op::Create => "created",
        Op::Update => "updated",
        Op::Delete => "deleted",
    }
}

/// Add an update of the rate limits of every declared site that carries a
/// secret in clear and is not already in the plan.
fn add_secret_rewrites(plan: &mut Plan, document: &ConfigDocument, live: &LiveState) {
    for site in document.sites.iter().flatten() {
        let Some(limits) = &site.rate_limits else {
            continue;
        };
        let identity = &limits.identity;
        let clear = identity
            .api_key_hmac_secret
            .as_deref()
            .is_some_and(|s| s != waf_common::rate_limit::SECRET_MASK)
            || identity
                .jwt
                .as_ref()
                .is_some_and(|j| j.is_hmac() && j.key != waf_common::rate_limit::SECRET_MASK);
        let key = site.key();
        if !clear || plan.changes.iter().any(|c| c.kind == Kind::RateLimits && c.key == key) {
            continue;
        }
        if let Some(object) = live.get(Kind::RateLimits, &key) {
            plan.changes.push(Change {
                kind: Kind::RateLimits,
                key,
                op: Op::Update,
                fields: vec!["identity (secret rewrite)".to_owned()],
                desired: None,
                live: Some(object.value.clone()),
                id: None,
                site_code: object.site_code.clone(),
                version: None,
            });
        }
    }
    plan.changes
        .sort_by(|a, b| match (a.op == Op::Delete, b.op == Op::Delete) {
            (false, false) => a.kind.cmp(&b.kind).then_with(|| a.key.cmp(&b.key)),
            (true, true) => b.kind.cmp(&a.kind).then_with(|| a.key.cmp(&b.key)),
            (false, true) => std::cmp::Ordering::Less,
            (true, false) => std::cmp::Ordering::Greater,
        });
}

/// Makes the changes of a plan through the admin API.
struct Applier<'a> {
    config: &'a AppConfig,
    sites: BTreeMap<String, &'a SiteSpec>,
    specs: &'a HashMap<String, SpecFile>,
    /// Site key to host code: the live ones, and those created by this run.
    codes: HashMap<String, String>,
}

impl<'a> Applier<'a> {
    fn new(config: &'a AppConfig, loaded: &'a Loaded, live: &LiveState) -> Self {
        let sites = loaded.document.sites.iter().flatten().map(|s| (s.key(), s)).collect();
        let codes = live
            .objects
            .iter()
            .filter(|o| o.kind == Kind::Site)
            .filter_map(|o| o.site_code.clone().map(|code| (o.key.clone(), code)))
            .collect();
        Self {
            config,
            sites,
            specs: &loaded.specs,
            codes,
        }
    }

    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> anyhow::Result<Value> {
        admin_call(self.config, method, path, body.map(JsonOrBytes::Json))
    }

    fn write(&self, method: &str, path: &str, body: Option<&Value>) -> anyhow::Result<Outcome> {
        let answer = self.call(method, path, body)?;
        Ok(
            if answer.get("approval_required").and_then(Value::as_bool) == Some(true) {
                Outcome::Held
            } else {
                Outcome::Done
            },
        )
    }

    /// The host code of a site reference: `None` for every site.
    fn code_of(&self, reference: &str) -> anyhow::Result<Option<String>> {
        let reference = site_ref(reference);
        if reference == ALL_SITES {
            return Ok(None);
        }
        if let Some(code) = reference.strip_prefix(CODE_PREFIX) {
            return Ok(Some(code.to_owned()));
        }
        self.codes
            .get(&reference)
            .cloned()
            .map(Some)
            .ok_or_else(|| anyhow!("site {reference} is neither declared nor live"))
    }

    fn site_code(&self, key: &str) -> anyhow::Result<String> {
        self.code_of(key)?
            .ok_or_else(|| anyhow!("{key} does not name one site"))
    }

    fn id(change: &Change) -> anyhow::Result<&str> {
        change
            .id
            .as_deref()
            .ok_or_else(|| anyhow!("the live {} {} has no id", change.kind, change.key))
    }

    fn apply(&mut self, change: &Change) -> anyhow::Result<Outcome> {
        let desired = change.desired.clone().unwrap_or(Value::Null);
        match (change.kind, change.op) {
            (Kind::Site, Op::Create) => {
                let answer = self.call("POST", "/api/hosts", Some(&host_body(&desired, true)))?;
                let code = answer
                    .pointer("/data/code")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("the admin API did not answer the new site's code"))?;
                self.codes.insert(change.key.clone(), code.to_owned());
                Ok(Outcome::Done)
            }
            (Kind::Site, Op::Update) => self.write(
                "PUT",
                &format!("/api/hosts/{}", Self::id(change)?),
                Some(&host_body(&desired, false)),
            ),
            (Kind::Site, Op::Delete) => self.write("DELETE", &format!("/api/hosts/{}", Self::id(change)?), None),
            (Kind::Backend, Op::Create) => {
                let mut body = backend_body(&desired);
                set(&mut body, "host_code", json!(self.site_code(site_of(&change.key))?));
                self.write("POST", "/api/lb-backends", Some(&body))
            }
            (Kind::Backend, Op::Update) => self.write(
                "PUT",
                &format!("/api/lb-backends/{}", Self::id(change)?),
                Some(&backend_body(&desired)),
            ),
            (Kind::Backend, Op::Delete) => {
                self.write("DELETE", &format!("/api/lb-backends/{}", Self::id(change)?), None)
            }
            (Kind::RateLimits, Op::Create | Op::Update) => {
                // The document's own limits, with their secrets: the plan
                // carries them masked.
                let limits = self
                    .sites
                    .get(&change.key)
                    .and_then(|s| s.rate_limits.as_ref())
                    .ok_or_else(|| anyhow!("site {} declares no rate_limits", change.key))?;
                if change.op == Op::Create && limits.is_empty() {
                    return Ok(Outcome::Skipped);
                }
                let body = serde_json::to_value(limits)?;
                self.write(
                    "PUT",
                    &format!("/api/rate-limits/{}", self.site_code(&change.key)?),
                    Some(&body),
                )
            }
            (Kind::ApiPolicy, Op::Create | Op::Update) => self.apply_api_policy(&change.key, &desired),
            (Kind::CustomRule, Op::Create) => {
                let mut body = desired.clone();
                rule_body(&mut body, self.code_of(&desired_site(&desired))?);
                self.write("POST", "/api/custom-rules", Some(&body))
            }
            (Kind::CustomRule, Op::Update) => {
                let mut body = desired.clone();
                rule_body(&mut body, self.code_of(&desired_site(&desired))?);
                if let Some(version) = change.version {
                    set(&mut body, "expected_version", json!(version));
                }
                self.write("PUT", &format!("/api/custom-rules/{}", Self::id(change)?), Some(&body))
            }
            (Kind::CustomRule, Op::Delete) => {
                self.write("DELETE", &format!("/api/custom-rules/{}", Self::id(change)?), None)
            }
            (Kind::RuleOverride, Op::Create | Op::Update) => {
                let body = json!({
                    "rule_id": desired.get("rule_id").cloned().unwrap_or(Value::Null),
                    "host_code": self.code_of(&desired_site(&desired))?,
                    "enabled": desired.get("enabled").cloned().unwrap_or(Value::Null),
                    "action_override": desired.get("action").cloned().unwrap_or(Value::Null),
                    "note": desired.get("note").cloned().unwrap_or(Value::Null),
                });
                self.write("POST", "/api/rules/overrides", Some(&body))
            }
            (Kind::RuleOverride, Op::Delete) => {
                self.write("DELETE", &format!("/api/rules/overrides/{}", Self::id(change)?), None)
            }
            (Kind::SemanticPolicy, Op::Create | Op::Update) => {
                let body = json!({
                    "family": desired.get("family").cloned().unwrap_or(Value::Null),
                    "mode": desired.get("mode").cloned().unwrap_or(Value::Null),
                    "rollout_bps": desired.get("rollout_bps").cloned().unwrap_or_else(|| json!(0)),
                    "sites": self.code_of(&desired_site(&desired))?.into_iter().collect::<Vec<_>>(),
                    "reason": REASON,
                });
                self.write("POST", "/api/semantic-policy/stage", Some(&body))
            }
            (Kind::SemanticPolicy, Op::Delete) => {
                let live = change.live.clone().unwrap_or(Value::Null);
                let body = json!({
                    "family": live.get("family").cloned().unwrap_or(Value::Null),
                    "mode": "inherit",
                    "sites": self.code_of(&desired_site(&live))?.into_iter().collect::<Vec<_>>(),
                    "reason": REASON,
                });
                self.write("POST", "/api/semantic-policy/stage", Some(&body))
            }
            // Stored with the site or versioned per site: removed with it.
            (Kind::RateLimits | Kind::ApiPolicy, Op::Delete) => Ok(Outcome::Skipped),
        }
    }

    /// Import the declared OpenAPI document when its digest differs, then
    /// set the modes that differ from the policy now in force.
    fn apply_api_policy(&self, key: &str, desired: &Value) -> anyhow::Result<Outcome> {
        let code = self.site_code(key)?;
        let current = self.call("GET", &format!("/api/api-security/{code}"), None)?;
        let live_digest = current
            .pointer("/data/spec/sha256")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let mut outcome = Outcome::Skipped;
        if let Some(want) = desired.get("spec_sha256").and_then(Value::as_str)
            && live_digest.as_deref() != Some(want)
        {
            let spec = self.specs.get(key).ok_or_else(|| {
                anyhow!("site {key}: the OpenAPI document in force is not {want} and the document names no spec_file")
            })?;
            let body = json!({
                "document": spec.text,
                "base_path": spec.base_path,
                "note": REASON,
                "activate": true,
                "reason": REASON,
            });
            outcome = self.write("POST", &format!("/api/api-security/{code}/specs"), Some(&body))?;
            if outcome == Outcome::Held {
                return Ok(outcome);
            }
        }
        let current = self.call("GET", &format!("/api/api-security/{code}"), None)?;
        let policy = current.pointer("/data/policy").cloned().unwrap_or(Value::Null);
        let Some(change) = mode_change(desired, &policy) else {
            return Ok(outcome);
        };
        let enforces = change_enforces(&change);
        let route = if enforces { "enforce" } else { "modes" };
        self.write("POST", &format!("/api/api-security/{code}/{route}"), Some(&change))
    }
}

/// Set `key` of the JSON object `body`.
fn set(body: &mut Value, key: &str, value: Value) {
    if let Some(object) = body.as_object_mut() {
        object.insert(key.to_owned(), value);
    }
}

fn desired_site(value: &Value) -> String {
    value
        .get("site")
        .and_then(Value::as_str)
        .unwrap_or(ALL_SITES)
        .to_owned()
}

/// A host create or update body from a desired site object.
fn host_body(site: &Value, create: bool) -> Value {
    let get = |k: &str| site.get(k).cloned().unwrap_or(Value::Null);
    let mut body = json!({
        "host": get("host"),
        "port": get("port"),
        "ssl": get("ssl"),
        "guard_status": get("guard"),
        "remote_host": site.pointer("/upstream/host").cloned().unwrap_or(Value::Null),
        "remote_port": site.pointer("/upstream/port").cloned().unwrap_or(Value::Null),
        "start_status": get("enabled"),
        "log_only_mode": get("log_only"),
    });
    let optional = [
        ("remote_ip", site.pointer("/upstream/ip").cloned()),
        ("remarks", site.get("remarks").cloned()),
        ("cert_file", site.get("cert_file").cloned()),
        ("key_file", site.get("key_file").cloned()),
        ("defense_config", site.get("defense").cloned()),
        ("load_balance_strategy", site.get("load_balance").cloned()),
    ];
    for (name, value) in optional {
        match value {
            Some(v) if !v.is_null() => set(&mut body, name, v),
            // A create needs every field present.
            _ if create => set(&mut body, name, Value::Null),
            _ => {}
        }
    }
    body
}

fn backend_body(backend: &Value) -> Value {
    let get = |k: &str| backend.get(k).cloned().unwrap_or(Value::Null);
    let mut body = json!({
        "backend_host": get("host"),
        "backend_port": get("port"),
        "weight": get("weight"),
        "enabled": get("enabled"),
        "health_check_interval_secs": get("health_check_interval_secs"),
    });
    if let Some(url) = backend.get("health_check_url").filter(|v| !v.is_null()) {
        set(&mut body, "health_check_url", url.clone());
    }
    body
}

/// A custom rule body: the desired object with its site as `host_code`.
fn rule_body(body: &mut Value, code: Option<String>) {
    if let Some(object) = body.as_object_mut() {
        object.remove("site");
        object.insert(
            "host_code".to_owned(),
            json!(code.unwrap_or_else(|| ALL_SITES.to_owned())),
        );
    }
}

/// The mode change that turns `policy` (as the admin API answers it) into
/// `desired`, or `None` when they match. A live route mode the document does
/// not list is set to the document's default mode, which removes it.
pub fn mode_change(desired: &Value, policy: &Value) -> Option<Value> {
    let mut change = serde_json::Map::new();
    for field in ["default_mode", "unknown_endpoint", "inventory"] {
        let want = desired.get(field);
        if want.is_some() && want != policy.get(field) {
            change.insert(field.to_owned(), want.cloned().unwrap_or(Value::Null));
        }
    }
    let default = desired.get("default_mode").cloned().unwrap_or_else(|| json!("observe"));
    let empty = Vec::new();
    let want_routes = desired.get("routes").and_then(Value::as_array).unwrap_or(&empty);
    let have_routes = policy.get("routes").and_then(Value::as_array).unwrap_or(&empty);
    let same_route = |a: &Value, b: &Value| a.get("method") == b.get("method") && a.get("path") == b.get("path");
    let mut routes: Vec<Value> = want_routes
        .iter()
        .filter(|w| !have_routes.contains(w))
        .cloned()
        .collect();
    for have in have_routes {
        if !want_routes.iter().any(|w| same_route(w, have)) && have.get("mode") != Some(&default) {
            routes.push(json!({ "method": have.get("method"), "path": have.get("path"), "mode": default }));
        }
    }
    if !routes.is_empty() {
        change.insert("routes".to_owned(), Value::Array(routes));
    }
    if change.is_empty() {
        return None;
    }
    change.insert("reason".to_owned(), json!(REASON));
    Some(Value::Object(change))
}

fn change_enforces(change: &Value) -> bool {
    let enforce = Some(&Value::String("enforce".to_owned()));
    change.get("default_mode") == enforce
        || change.get("unknown_endpoint") == enforce
        || change
            .get("routes")
            .and_then(Value::as_array)
            .is_some_and(|r| r.iter().any(|r| r.get("mode") == enforce))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::literal_string_with_formatting_args
    )]

    use super::*;
    use waf_common::declarative::API_VERSION;

    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Self {
            let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-scratch");
            let dir = root.join(format!("declarative-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("openapi")).unwrap();
            Self(dir)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn env_references_are_expanded_in_strings_only_and_unset_ones_refused() {
        let lookup = |name: &str| (name == "SECRET").then(|| "s3\"cr}et".to_owned());
        let mut value = json!({ "a": "x-${env:SECRET}-y", "b": ["${env:SECRET}"], "c": 1 });
        expand_env(&mut value, &lookup).unwrap();
        assert_eq!(value, json!({ "a": "x-s3\"cr}et-y", "b": ["s3\"cr}et"], "c": 1 }));
        let mut unset = json!("${env:MISSING}");
        assert!(expand_env(&mut unset, &lookup).unwrap_err().contains("MISSING"));
        let mut open = json!("${env:SECRET");
        assert!(expand_env(&mut open, &lookup).is_err());
    }

    #[test]
    fn a_directory_is_merged_in_name_order_and_spec_files_are_hashed() {
        let dir = Dir::new("load");
        let spec = "openapi: 3.0.3\ninfo: { title: t, version: '1' }\npaths: {}\n";
        std::fs::write(dir.0.join("openapi/shop.yaml"), spec).unwrap();
        std::fs::write(
            dir.0.join("10-sites.yaml"),
            format!(
                "apiVersion: {API_VERSION}\nmetadata: {{ name: prod }}\nsites:\n  - host: shop.example\n    upstream: {{ host: 10.0.0.1, port: 8080 }}\n    api_policy: {{ spec_file: openapi/shop.yaml }}\n"
            ),
        )
        .unwrap();
        std::fs::write(
            dir.0.join("20-rules.json"),
            format!(r#"{{ "apiVersion": "{API_VERSION}", "custom_rules": [ {{ "name": "a" }} ] }}"#),
        )
        .unwrap();
        std::fs::write(dir.0.join("README.md"), "not read").unwrap();
        let loaded = load(&dir.0).unwrap();
        assert_eq!(loaded.document.metadata.name.as_deref(), Some("prod"));
        assert_eq!(loaded.document.custom_rules.as_ref().map(Vec::len), Some(1));
        let api = loaded.document.sites.as_ref().unwrap()[0].api_policy.as_ref().unwrap();
        assert_eq!(api.spec_sha256.as_deref(), Some(sha256_hex(spec.as_bytes()).as_str()));
        assert_eq!(loaded.specs["shop.example:80"].text, spec);
        assert!(DesiredState::from_document(&loaded.document).is_ok());
        // The redacted form never carries the file name or the text.
        let stored = serde_json::to_string(&loaded.document.redacted()).unwrap();
        assert!(!stored.contains("spec_file") && !stored.contains("openapi: 3.0.3"));
    }

    /// The example of docs/declarative-config.md is a document `apply` takes.
    #[test]
    fn the_documented_example_is_a_valid_document() {
        let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/declarative-config.md");
        let text = std::fs::read_to_string(docs).unwrap();
        let start = text.find("```yaml\napiVersion:").unwrap() + "```yaml\n".len();
        let example = &text[start..start + text[start..].find("```").unwrap()];
        let dir = Dir::new("docs");
        std::fs::write(dir.0.join("openapi/shop.yaml"), "openapi: 3.0.3\n").unwrap();
        std::fs::write(
            dir.0.join("waf.yaml"),
            example.replace("${env:PARTNER_API_KEY}", "partner-key-from-the-environment"),
        )
        .unwrap();
        let loaded = load(&dir.0).unwrap();
        let desired = desired_of(&loaded.document).unwrap();
        // A site with its backends, rate limits and API policy, a rule, two
        // overrides and a semantic entry.
        assert_eq!(desired.len(), 9);
        let stored = serde_json::to_string(&loaded.document.redacted()).unwrap();
        assert!(!stored.contains("partner-key-from-the-environment"));
    }

    /// A custom rule the admin API would refuse stops `apply` before its
    /// first write: a blank value (`starts_with ""` matches every request)
    /// and a blank name are reported, each naming its rule.
    #[test]
    fn custom_rules_the_api_refuses_are_reported_before_anything_is_written() {
        let document: ConfigDocument = serde_json::from_value(json!({
            "apiVersion": API_VERSION,
            "custom_rules": [
                { "name": "match all", "conditions": [{ "field": "path", "operator": "starts_with", "value": "" }] },
                { "name": "  ", "conditions": [{ "field": "path", "operator": "eq", "value": "/x" }] },
                { "name": "empty query", "conditions": [{ "field": "query", "operator": "eq", "value": "" }] },
                { "name": "admin", "conditions": [{ "field": "path", "operator": "starts_with", "value": "/admin" }] }
            ]
        }))
        .unwrap();
        let text = format!("{:#}", desired_of(&document).map(|_| ()).unwrap_err());
        assert!(
            text.contains("custom_rule */match all: condition 0: the value is empty"),
            "{text}"
        );
        assert!(text.contains("custom_rule: a rule has no name"), "{text}");
        assert!(!text.contains("empty query") && !text.contains("*/admin"), "{text}");

        let valid: ConfigDocument = serde_json::from_value(json!({
            "apiVersion": API_VERSION,
            "custom_rules": [
                { "name": "admin", "conditions": [{ "field": "path", "operator": "starts_with", "value": "/admin" }] }
            ]
        }))
        .unwrap();
        assert_eq!(desired_of(&valid).unwrap().len(), 1);
    }

    #[test]
    fn a_wrong_spec_digest_is_refused() {
        let dir = Dir::new("digest");
        std::fs::write(dir.0.join("openapi/a.yaml"), "openapi: 3.0.3\n").unwrap();
        let file = dir.0.join("site.yaml");
        std::fs::write(
            &file,
            format!(
                "apiVersion: {API_VERSION}\nsites:\n  - host: a\n    upstream: {{ host: b, port: 1 }}\n    api_policy: {{ spec_file: openapi/a.yaml, spec_sha256: '{}' }}\n",
                "0".repeat(64)
            ),
        )
        .unwrap();
        assert!(load(&file).unwrap_err().to_string().contains("is not the SHA-256"));
    }

    #[test]
    fn host_bodies_carry_every_field_on_create_and_only_set_ones_on_update() {
        let site = json!({
            "host": "shop.example", "port": 80, "ssl": false, "guard": true, "enabled": true, "log_only": false,
            "upstream": { "host": "10.0.0.1", "port": 8080 }, "remarks": "r"
        });
        let create = host_body(&site, true);
        assert_eq!(create["remote_host"], json!("10.0.0.1"));
        assert_eq!(create["guard_status"], json!(true));
        assert!(create.get("cert_file").is_some_and(Value::is_null));
        let update = host_body(&site, false);
        assert!(update.get("cert_file").is_none());
        assert_eq!(update["remarks"], json!("r"));
    }

    #[test]
    fn a_mode_change_sets_what_differs_and_removes_undeclared_routes() {
        let desired = json!({
            "default_mode": "observe", "unknown_endpoint": "off", "inventory": true,
            "routes": [ { "method": "POST", "path": "/users", "mode": "enforce" } ]
        });
        let policy = json!({
            "default_mode": "observe", "unknown_endpoint": "observe", "inventory": true,
            "routes": [ { "method": "GET", "path": "/users", "mode": "off" } ]
        });
        let change = mode_change(&desired, &policy).unwrap();
        assert_eq!(change["unknown_endpoint"], json!("off"));
        assert!(change.get("default_mode").is_none());
        assert_eq!(
            change["routes"],
            json!([
                { "method": "POST", "path": "/users", "mode": "enforce" },
                { "method": "GET", "path": "/users", "mode": "observe" }
            ])
        );
        assert!(change_enforces(&change));
        let same = json!({ "default_mode": "observe", "unknown_endpoint": "off", "inventory": true, "routes": desired["routes"] });
        assert!(mode_change(&desired, &same).is_none());
    }

    #[test]
    fn the_plan_text_says_what_prune_would_do() {
        let plan = Plan {
            changes: vec![Change {
                kind: Kind::CustomRule,
                key: "*/a".to_owned(),
                op: Op::Delete,
                fields: Vec::new(),
                desired: None,
                live: None,
                id: Some("1".to_owned()),
                site_code: None,
                version: None,
            }],
            unchanged: 2,
            conflicts: Vec::new(),
            runtime_overrides: Vec::new(),
        };
        assert!(render_plan(&plan, false).contains("? custom_rule */a (live, not declared; --prune deletes it)"));
        assert!(render_plan(&plan, false).contains("1 not declared, 2 unchanged"));
        assert!(render_plan(&plan, true).contains("- custom_rule */a"));
    }
}
