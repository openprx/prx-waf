//! B03: a signed CRS rule pack from install to rollback, on a real engine.
//!
//! The engine starts on a one-rule `[owasp] rules_dir` pack. Packs are built
//! here, signed with an Ed25519 key made at test time (no key is committed),
//! and installed through [`RulePackManager`]: nothing changes on the request
//! path until approval, a pack that does not compile ready is refused and
//! the pack in force stays, a canary takes exactly the requests its split
//! selects, a rollback puts the previous pack back, and a restart restores
//! the pinned pack from the store.
//!
//! Temporary directories come from `std::env::temp_dir()` (set `TMPDIR` to
//! keep them elsewhere) and are removed at the end of each test.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest as _, Sha256};
use waf_common::config::OwaspConfig;
use waf_common::rule_packs::RulePacksConfig;
use waf_common::{HostConfig, RequestCtx, WafAction};
use waf_engine::rule_pack::archive::{PackFiles, write_tar};
use waf_engine::rule_pack::live::CanarySplit;
use waf_engine::rule_pack::{PackError, RulePackManager};
use waf_engine::{WafEngine, WafEngineConfig};
use waf_storage::Database;

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;

/// A directory under the temporary directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Fallible<Self> {
        let dir = std::env::temp_dir().join(format!("prx-waf-b03-{tag}-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A CRS rule denying every path that contains `needle`.
fn rule(id: &str, needle: &str) -> String {
    format!(
        "rules:\n  - id: \"{id}\"\n    name: \"{id}\"\n    category: \"test\"\n    severity: critical\n    \
         paranoia: 1\n    field: path\n    operator: contains\n    value: \"{needle}\"\n    action: block\n"
    )
}

fn manifest(name: &str, version: &str, files: &[(&str, &str)], request_rules: usize) -> String {
    let mut text = format!(
        "name = \"{name}\"\nversion = \"{version}\"\nupstream = \"test\"\ndeclared = {request_rules}\n\
         request_rules = {request_rules}\nresponse_rules = 0\n"
    );
    for (path, body) in files {
        let _ = write!(
            text,
            "\n[[files]]\npath = \"{path}\"\nsha256 = \"{}\"\n",
            hex::encode(Sha256::digest(body.as_bytes()))
        );
    }
    text
}

/// A pack archive of `files`, its manifest claiming `request_rules`, signed
/// by `key`.
fn pack(version: &str, files: &[(&str, &str)], request_rules: usize, key: &SigningKey) -> Fallible<Vec<u8>> {
    let manifest = manifest("test-pack", version, files, request_rules);
    let mut all = PackFiles::new();
    for (path, body) in files {
        all.insert((*path).to_owned(), body.as_bytes().to_vec());
    }
    let signature = key.sign(manifest.as_bytes());
    all.insert(
        "pack.toml.sig".to_owned(),
        hex::encode(signature.to_bytes()).into_bytes(),
    );
    all.insert("pack.toml".to_owned(), manifest.into_bytes());
    Ok(write_tar(&all)?)
}

/// The `[owasp] rules_dir` pack the engine starts on: one rule denying
/// `/blocked-by-base`.
fn base_pack(dir: &Path) -> Fallible<()> {
    let body = rule("BASE-1", "/blocked-by-base");
    std::fs::write(dir.join("base.yaml"), &body)?;
    std::fs::write(dir.join("pack.toml"), manifest("base", "0", &[], 1))?;
    Ok(())
}

fn engine(base: &Path) -> Fallible<WafEngine> {
    Ok(WafEngine::new(
        Arc::new(Database::connect_lazy_for_tests()?),
        WafEngineConfig {
            owasp: OwaspConfig {
                rules_dir: Some(base.to_path_buf()),
                ..OwaspConfig::default()
            },
            ..WafEngineConfig::default()
        },
    ))
}

fn manager(store: &Path, key: &SigningKey) -> Fallible<RulePackManager> {
    let config = RulePacksConfig {
        store_dir: Some(store.to_path_buf()),
        trusted_keys: vec![hex::encode(key.verifying_key().to_bytes())],
        ..RulePacksConfig::default()
    };
    config.validate()?;
    Ok(RulePackManager::open(&config)?.ok_or("a store_dir enables the manager")?)
}

/// A site with only the CRS on, so the pack in force alone decides.
fn host(code: &str) -> Arc<HostConfig> {
    let mut host = HostConfig {
        code: code.into(),
        host: format!("{code}.example.com"),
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
    defense.cc = false;
    defense.owasp_set = true;
    Arc::new(host)
}

/// Whether the engine refuses `path` on site `code`, for request `req_id`.
async fn blocked(engine: &WafEngine, code: &str, path: &str, req_id: &str, n: u32) -> bool {
    let host = host(code);
    let mut headers = HashMap::new();
    headers.insert("user-agent".to_owned(), "Mozilla/5.0 (rule-pack-test)".to_owned());
    let octets = n.to_be_bytes();
    let mut ctx = RequestCtx {
        req_id: req_id.to_owned(),
        client_ip: IpAddr::V4(Ipv4Addr::new(198, 18, octets[2], octets[3])),
        client_port: 40000,
        method: "GET".to_owned(),
        host: host.host.clone(),
        port: 80,
        path: path.to_owned(),
        query: String::new(),
        headers,
        body_preview: Bytes::new(),
        content_length: 0,
        is_tls: false,
        host_config: host,
        geo: None,
    };
    !matches!(engine.inspect(&mut ctx).await.action, WafAction::Allow)
}

struct World {
    base: TempDir,
    store: TempDir,
    engine: WafEngine,
    manager: RulePackManager,
    key: SigningKey,
}

fn world() -> Fallible<World> {
    let base = TempDir::new("base")?;
    base_pack(&base.0)?;
    let store = TempDir::new("store")?;
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let engine = engine(&base.0)?;
    assert!(
        engine.rule_pack_ready(),
        "the base pack is complete: {:?}",
        engine.owasp_check().pack()
    );
    let manager = manager(&store.0, &key)?;
    Ok(World {
        base,
        store,
        engine,
        manager,
        key,
    })
}

#[tokio::test]
async fn a_pack_blocks_only_after_approval_and_reports_its_diff() -> Fallible<()> {
    let w = world()?;
    let body = rule("T-1", "/blocked-by-pack");
    let archive = pack("1.0", &[("t.yaml", &body)], 1, &w.key)?;

    assert!(blocked(&w.engine, "h1", "/blocked-by-base", "r0", 1).await);
    let staged = w.manager.stage_archive(&w.engine, &archive, "upload", "alice").await?;
    assert_eq!(staged.diff.added, vec!["T-1".to_owned()]);
    assert_eq!(staged.diff.removed, vec!["BASE-1".to_owned()]);
    assert!(staged.pack.signer.is_some(), "signed by the trusted key");

    // Installed, compiled, not yet in force.
    assert!(!blocked(&w.engine, "h1", "/blocked-by-pack", "r1", 2).await);
    assert!(blocked(&w.engine, "h1", "/blocked-by-base", "r2", 3).await);

    let approved = w.manager.approve(&w.engine, &staged.pack.digest, "alice").await?;
    assert_eq!(approved.active.as_deref(), Some(staged.pack.digest.as_str()));
    assert!(blocked(&w.engine, "h1", "/blocked-by-pack", "r3", 4).await);
    assert!(!blocked(&w.engine, "h1", "/blocked-by-base", "r4", 5).await);
    assert_eq!(
        w.engine.crs_active().digest.as_deref(),
        Some(staged.pack.digest.as_str())
    );

    let view = w.manager.view(&w.engine).await;
    let actions: Vec<&str> = view.history.iter().map(|e| e.action.as_str()).collect();
    assert!(
        actions.contains(&"install") && actions.contains(&"approve"),
        "{actions:?}"
    );
    assert!(view.history.iter().all(|e| e.actor == "alice"));
    Ok(())
}

#[tokio::test]
async fn refused_packs_leave_the_pack_in_force() -> Fallible<()> {
    let w = world()?;
    let body = rule("T-1", "/blocked-by-pack");

    // Compiles fewer rules than the manifest claims: degraded, refused.
    let short = pack("1.0", &[("t.yaml", &body)], 5, &w.key)?;
    let err = w.manager.stage_archive(&w.engine, &short, "upload", "bob").await;
    assert!(matches!(err, Err(PackError::Compile(_))), "{err:?}");

    // Not YAML at all: refused at the compile, too.
    let broken = pack("1.0", &[("t.yaml", "rules: [ {")], 1, &w.key)?;
    let err = w.manager.stage_archive(&w.engine, &broken, "upload", "bob").await;
    assert!(matches!(err, Err(PackError::Compile(_))), "{err:?}");

    // Signed by a key the node does not trust.
    let stranger = SigningKey::generate(&mut rand::rngs::OsRng);
    let untrusted = pack("1.0", &[("t.yaml", &body)], 1, &stranger)?;
    let err = w.manager.stage_archive(&w.engine, &untrusted, "upload", "bob").await;
    assert!(matches!(err, Err(PackError::Signature(_))), "{err:?}");

    assert!(w.engine.crs_active().digest.is_some(), "the base pack has a digest");
    assert!(blocked(&w.engine, "h1", "/blocked-by-base", "r1", 1).await);
    assert!(!blocked(&w.engine, "h1", "/blocked-by-pack", "r2", 2).await);
    assert!(w.manager.view(&w.engine).await.packs.is_empty(), "nothing kept");
    Ok(())
}

#[tokio::test]
async fn rollback_restores_the_previous_pack_and_then_the_base() -> Fallible<()> {
    let w = world()?;
    let one = rule("T-1", "/blocked-by-one");
    let two = rule("T-2", "/blocked-by-two");
    let first = w
        .manager
        .stage_archive(
            &w.engine,
            &pack("1.0", &[("t.yaml", &one)], 1, &w.key)?,
            "upload",
            "ops",
        )
        .await?;
    let second = w
        .manager
        .stage_archive(
            &w.engine,
            &pack("2.0", &[("t.yaml", &two)], 1, &w.key)?,
            "upload",
            "ops",
        )
        .await?;
    w.manager.approve(&w.engine, &first.pack.digest, "ops").await?;
    w.manager.approve(&w.engine, &second.pack.digest, "ops").await?;
    assert!(blocked(&w.engine, "h1", "/blocked-by-two", "r1", 1).await);

    let back = w.manager.rollback(&w.engine, "ops").await?;
    assert_eq!(back.active.as_deref(), Some(first.pack.digest.as_str()));
    assert!(blocked(&w.engine, "h1", "/blocked-by-one", "r2", 2).await);
    assert!(!blocked(&w.engine, "h1", "/blocked-by-two", "r3", 3).await);

    let base = w.manager.rollback(&w.engine, "ops").await?;
    assert_eq!(base.active, None, "the [owasp] rules_dir pack");
    assert!(blocked(&w.engine, "h1", "/blocked-by-base", "r4", 4).await);
    assert!(!blocked(&w.engine, "h1", "/blocked-by-one", "r5", 5).await);

    assert!(w.manager.rollback(&w.engine, "ops").await.is_err(), "nothing left");
    Ok(())
}

#[tokio::test]
async fn a_canary_takes_exactly_the_requests_its_split_selects() -> Fallible<()> {
    let w = world()?;
    let body = rule("T-1", "/blocked-by-pack");
    let staged = w
        .manager
        .stage_archive(
            &w.engine,
            &pack("1.0", &[("t.yaml", &body)], 1, &w.key)?,
            "upload",
            "ops",
        )
        .await?;
    let split = CanarySplit {
        percent: 30,
        sites: vec!["vip".to_owned()],
    };
    w.manager
        .start_canary(&w.engine, &staged.pack.digest, split.clone(), "ops")
        .await?;

    let mut taken = 0u64;
    for n in 0..200u32 {
        let req_id = format!("req-{n}");
        let expected = split.selects(&req_id, "h1");
        assert_eq!(
            blocked(&w.engine, "h1", "/blocked-by-pack", &req_id, n).await,
            expected,
            "{req_id}"
        );
        // The same request id is split the same way every time.
        assert_eq!(
            blocked(&w.engine, "h1", "/blocked-by-pack", &req_id, n).await,
            expected,
            "{req_id}"
        );
        taken += u64::from(expected);
    }
    assert!((30..=90).contains(&taken), "about 30% of 200: {taken}");
    // Every request of a listed site.
    for n in 0..20u32 {
        assert!(blocked(&w.engine, "vip", "/blocked-by-pack", &format!("vip-{n}"), 1000 + n).await);
    }
    let canary = w.engine.crs_canary().ok_or("a canary runs")?;
    assert_eq!(canary.slot.counters().1, taken * 2 + 20, "canary detections");

    w.manager.promote(&w.engine, "ops").await?;
    assert!(w.engine.crs_canary().is_none());
    assert_eq!(
        w.engine.crs_active().digest.as_deref(),
        Some(staged.pack.digest.as_str())
    );
    for n in 0..20u32 {
        assert!(blocked(&w.engine, "h1", "/blocked-by-pack", &format!("after-{n}"), 2000 + n).await);
    }

    // A second canary, aborted: the pack in force alone decides again.
    let other = rule("T-2", "/blocked-by-other");
    let next = w
        .manager
        .stage_archive(
            &w.engine,
            &pack("2.0", &[("t.yaml", &other)], 1, &w.key)?,
            "upload",
            "ops",
        )
        .await?;
    let all = CanarySplit {
        percent: 100,
        sites: Vec::new(),
    };
    w.manager.start_canary(&w.engine, &next.pack.digest, all, "ops").await?;
    assert!(blocked(&w.engine, "h1", "/blocked-by-other", "c1", 3000).await);
    w.manager.abort(&w.engine, "ops").await?;
    assert!(!blocked(&w.engine, "h1", "/blocked-by-other", "c2", 3001).await);
    assert!(blocked(&w.engine, "h1", "/blocked-by-pack", "c3", 3002).await);
    Ok(())
}

#[tokio::test]
async fn a_restart_restores_the_pinned_pack() -> Fallible<()> {
    let w = world()?;
    let body = rule("T-1", "/blocked-by-pack");
    let staged = w
        .manager
        .stage_archive(
            &w.engine,
            &pack("1.0", &[("t.yaml", &body)], 1, &w.key)?,
            "upload",
            "ops",
        )
        .await?;
    w.manager.approve(&w.engine, &staged.pack.digest, "ops").await?;

    // A new process on the same store and the same base pack.
    let restarted = engine(&w.base.0)?;
    assert!(
        !blocked(&restarted, "h1", "/blocked-by-pack", "r1", 1).await,
        "before restore"
    );
    let again = manager(&w.store.0, &w.key)?;
    again.restore(&restarted).await;
    assert!(blocked(&restarted, "h1", "/blocked-by-pack", "r2", 2).await);
    assert_eq!(
        restarted.crs_active().digest.as_deref(),
        Some(staged.pack.digest.as_str())
    );

    // A store whose node no longer trusts the signer keeps the base pack.
    let other = SigningKey::generate(&mut rand::rngs::OsRng);
    let distrustful = engine(&w.base.0)?;
    manager(&w.store.0, &other)?.restore(&distrustful).await;
    assert!(!blocked(&distrustful, "h1", "/blocked-by-pack", "r3", 3).await);
    assert!(blocked(&distrustful, "h1", "/blocked-by-base", "r4", 4).await);
    Ok(())
}
