#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use serde_json::json;

use super::*;

fn document(value: Value) -> ConfigDocument {
    serde_json::from_value(value).expect("a valid document")
}

fn desired(value: Value) -> DesiredState {
    DesiredState::from_document(&document(value)).expect("a valid desired state")
}

fn shop() -> Value {
    json!({
        "host": "Shop.Example",
        "upstream": { "host": "10.0.0.5", "port": 8080 },
        "backends": [ { "host": "10.0.0.6", "port": 8080, "weight": 2 } ],
        "rate_limits": { "policies": [ { "name": "login", "path": "/login", "requests": 5 } ] },
        "api_policy": { "default_mode": "observe", "routes": [ { "method": "get", "path": "/users", "mode": "observe" } ] }
    })
}

/// The live state a document describes, as the admin API would build it.
fn live_of(doc: &ConfigDocument) -> LiveState {
    let mut objects = Vec::new();
    for (i, site) in doc.sites.clone().unwrap_or_default().iter().enumerate() {
        let code = format!("code{i}");
        let key = site.key();
        objects.push(LiveObject::site(&format!("id{i}"), &code, site).unwrap());
        for (j, backend) in site.backends.clone().unwrap_or_default().iter().enumerate() {
            objects.push(LiveObject::backend(&format!("b{i}{j}"), &key, &code, backend).unwrap());
        }
        let limits = site.rate_limits.clone().unwrap_or_default();
        objects.push(LiveObject::rate_limits(&key, &code, &limits).unwrap());
        let api = site.api_policy.clone().map_or_else(ApiPolicy::default, |a| ApiPolicy {
            spec_id: None,
            inventory: a.inventory,
            default_mode: a.default_mode,
            unknown_endpoint: a.unknown_endpoint,
            unknown_fields: None,
            routes: normalized_routes(a.default_mode, &a.routes),
        });
        let sha = site.api_policy.as_ref().and_then(|a| a.spec_sha256.clone());
        objects.push(LiveObject::api_policy(&key, &code, &api, sha.as_deref(), Some(1)).unwrap());
    }
    for (i, rule) in doc.custom_rules.clone().unwrap_or_default().iter().enumerate() {
        objects.push(LiveObject::custom_rule(&format!("r{i}"), "code0", rule, 1).unwrap());
    }
    for (i, rule) in doc.rule_overrides.clone().unwrap_or_default().iter().enumerate() {
        objects.push(LiveObject::rule_override(&i.to_string(), None, rule).unwrap());
    }
    for entry in doc.semantic_policy.clone().unwrap_or_default() {
        objects.push(LiveObject::semantic(None, &entry, 3).unwrap());
    }
    LiveState::new(objects)
}

#[test]
fn a_document_compared_with_its_own_live_state_is_in_sync() {
    let doc = document(json!({
        "apiVersion": API_VERSION,
        "sites": [shop()],
        "custom_rules": [ { "site": "shop.example", "name": "no-admin", "conditions": [ { "field": "path", "operator": "starts_with", "value": "/admin" } ] } ],
        "rule_overrides": [ { "rule_id": " 942100 ", "enabled": false, "note": "fp" } ],
        "semantic_policy": [ { "family": "sql_injection", "mode": "log_only", "rollout_bps": 500 } ]
    }));
    let plan = diff(&DesiredState::from_document(&doc).unwrap(), &live_of(&doc));
    assert!(plan.in_sync(), "{plan:#?}");
    // 1 site, 1 backend, rate limits, api policy, 1 rule, 1 override, 1 entry.
    assert_eq!(plan.unchanged, 7);
}

#[test]
fn a_changed_field_is_named_with_its_path() {
    let doc = document(json!({ "apiVersion": API_VERSION, "sites": [shop()] }));
    let mut live = live_of(&doc);
    let site = live.objects.iter_mut().find(|o| o.kind == Kind::Site).unwrap();
    site.value["upstream"]["port"] = json!(9090);
    site.value["log_only"] = json!(true);
    let plan = diff(&DesiredState::from_document(&doc).unwrap(), &live);
    assert_eq!(plan.changes.len(), 1);
    let change = &plan.changes[0];
    assert_eq!(
        (change.kind, change.op, change.key.as_str()),
        (Kind::Site, Op::Update, "shop.example:80")
    );
    assert_eq!(change.fields, vec!["log_only".to_owned(), "upstream.port".to_owned()]);
    assert_eq!(change.id.as_deref(), Some("id0"));
    assert_eq!(change.site_code.as_deref(), Some("code0"));
}

#[test]
fn a_site_field_left_out_is_not_managed() {
    let doc = document(json!({ "apiVersion": API_VERSION, "sites": [shop()] }));
    let mut live = live_of(&doc);
    let site = live.objects.iter_mut().find(|o| o.kind == Kind::Site).unwrap();
    site.value["remarks"] = json!("set in the UI");
    site.value["upstream"]["ip"] = json!("10.0.0.5");
    site.value["load_balance"] = json!("ip_hash");
    assert!(diff(&DesiredState::from_document(&doc).unwrap(), &live).in_sync());
}

#[test]
fn an_override_compares_every_field() {
    let doc =
        document(json!({ "apiVersion": API_VERSION, "rule_overrides": [ { "rule_id": "942100", "action": "LOG" } ] }));
    let mut live = live_of(&doc);
    live.objects[0].value["enabled"] = json!(false);
    let plan = diff(&DesiredState::from_document(&doc).unwrap(), &live);
    assert_eq!(plan.changes.len(), 1);
    assert_eq!(plan.changes[0].fields, vec!["enabled".to_owned()]);
    // The action is compared in its canonical spelling.
    assert_eq!(plan.changes[0].desired.as_ref().unwrap()["action"], json!("log"));
}

#[test]
fn an_absent_list_is_not_managed_and_an_empty_one_claims_everything() {
    let full = document(json!({
        "apiVersion": API_VERSION,
        "custom_rules": [ { "name": "a" }, { "name": "b" } ],
        "semantic_policy": [ { "family": "xss", "mode": "off" } ]
    }));
    let live = live_of(&full);
    let unmanaged = desired(json!({ "apiVersion": API_VERSION }));
    assert!(diff(&unmanaged, &live).in_sync());
    let empty = desired(json!({ "apiVersion": API_VERSION, "custom_rules": [], "semantic_policy": [] }));
    let plan = diff(&empty, &live);
    let ops: Vec<(Kind, Op, &str)> = plan.changes.iter().map(|c| (c.kind, c.op, c.key.as_str())).collect();
    // Deletes run in reverse creation order: the semantic entry first.
    assert_eq!(
        ops,
        vec![
            (Kind::SemanticPolicy, Op::Delete, "*/xss"),
            (Kind::CustomRule, Op::Delete, "*/a"),
            (Kind::CustomRule, Op::Delete, "*/b"),
        ]
    );
    assert_eq!(plan.changes[1].id.as_deref(), Some("r0"));
    assert_eq!(plan.summary().delete, 3);
}

#[test]
fn backends_are_managed_per_site_and_go_with_an_undeclared_site() {
    let two = document(json!({
        "apiVersion": API_VERSION,
        "sites": [
            shop(),
            { "host": "blog.example", "port": 8080, "upstream": { "host": "10.0.0.9", "port": 80 },
              "backends": [ { "host": "10.0.0.10", "port": 80 } ] }
        ]
    }));
    let live = live_of(&two);
    // shop without a backends list: its pool is not compared; blog is not
    // declared, so blog and its backend are undeclared.
    let mut site = shop();
    site.as_object_mut().unwrap().remove("backends");
    let plan = diff(&desired(json!({ "apiVersion": API_VERSION, "sites": [site] })), &live);
    let ops: Vec<(Kind, Op, &str)> = plan.changes.iter().map(|c| (c.kind, c.op, c.key.as_str())).collect();
    assert_eq!(
        ops,
        vec![
            (Kind::Backend, Op::Delete, "blog.example:8080/10.0.0.10:80"),
            (Kind::Site, Op::Delete, "blog.example:8080"),
        ]
    );
    // An empty backends list claims shop's pool.
    let mut site = shop();
    site["backends"] = json!([]);
    let plan = diff(
        &desired(json!({ "apiVersion": API_VERSION, "sites": [site, two.sites.as_ref().unwrap()[1].clone()] })),
        &live,
    );
    let ops: Vec<(Kind, Op, &str)> = plan.changes.iter().map(|c| (c.kind, c.op, c.key.as_str())).collect();
    assert_eq!(ops, vec![(Kind::Backend, Op::Delete, "shop.example:80/10.0.0.6:8080")]);
}

#[test]
fn rate_limit_secrets_compare_as_digest_and_mask_and_are_never_kept_in_clear() {
    let mut site = shop();
    site["rate_limits"]["identity"] = json!({
        "api_key_header": "x-api-key",
        "api_keys": [ { "id": "partner", "key": "plain-key-1" } ],
        "api_key_hmac_secret": "hmac-secret-value"
    });
    let doc = document(json!({ "apiVersion": API_VERSION, "sites": [site] }));
    // The admin API stores the digest and the secret.
    let mut stored: RateLimitConfig = doc.sites.as_ref().unwrap()[0].rate_limits.clone().unwrap();
    stored.resolve_for_storage(&RateLimitConfig::default()).unwrap();
    let mut live = live_of(&doc);
    let limits = live.objects.iter_mut().find(|o| o.kind == Kind::RateLimits).unwrap();
    *limits = LiveObject::rate_limits("shop.example:80", "code0", &stored).unwrap();
    assert!(diff(&DesiredState::from_document(&doc).unwrap(), &live).in_sync());

    let text = serde_json::to_string(&live).unwrap() + &serde_json::to_string(&doc.redacted()).unwrap();
    assert!(
        !text.contains("plain-key-1") && !text.contains("hmac-secret-value"),
        "{text}"
    );
    assert!(text.contains(&api_key_digest("plain-key-1")));
}

#[test]
fn duplicates_are_refused_on_the_desired_side_and_reported_on_the_live_side() {
    let errors = DesiredState::from_document(&document(json!({
        "apiVersion": "prx-waf/v0",
        "custom_rules": [ { "name": "a" }, { "site": "*", "name": "a" } ],
        "semantic_policy": [ { "family": "xss", "mode": "loud" } ]
    })))
    .unwrap_err();
    assert_eq!(errors.len(), 3, "{errors:?}");
    assert!(errors[0].contains("apiVersion"));
    assert!(errors.iter().any(|e| e.contains("custom_rule */a is declared twice")));
    assert!(errors.iter().any(|e| e.starts_with("semantic_policy */xss")));

    let rule: CustomRuleSpec = serde_json::from_value(json!({ "name": "a" })).unwrap();
    let live = LiveState::new(vec![
        LiveObject::custom_rule("1", "*", &rule, 1).unwrap(),
        LiveObject::custom_rule("2", "*", &rule, 1).unwrap(),
    ]);
    assert_eq!(live.objects.len(), 1);
    assert_eq!(
        live.conflicts,
        vec!["custom_rule */a: 2 live rows have this key".to_owned()]
    );
    let plan = diff(
        &desired(json!({ "apiVersion": API_VERSION, "custom_rules": [ { "name": "a" } ] })),
        &live,
    );
    assert!(!plan.in_sync());
    assert_eq!(plan.changes, Vec::new());
}

#[test]
fn an_export_applies_back_unchanged() {
    let doc = document(json!({
        "apiVersion": API_VERSION,
        "sites": [shop()],
        "custom_rules": [ { "name": "a", "script": "  " } ],
        "rule_overrides": [ { "rule_id": "942100", "site": "shop.example:80", "enabled": true } ],
        "semantic_policy": [ { "site": "shop.example", "family": "xss", "mode": "enforce", "rollout_bps": 100 } ]
    }));
    let live = live_of(&doc);
    let exported = live.to_document().unwrap();
    assert_eq!(exported.api_version, API_VERSION);
    // Round trip through text, as `prx-waf export` and `apply` do.
    let text = serde_json::to_string(&exported).unwrap();
    let back: ConfigDocument = serde_json::from_str(&text).unwrap();
    assert!(diff(&DesiredState::from_document(&back).unwrap(), &live).in_sync());
}

#[test]
fn site_references_have_one_spelling() {
    assert_eq!(site_ref(""), "*");
    assert_eq!(site_ref(" * "), "*");
    assert_eq!(site_ref("Shop.Example"), "shop.example:80");
    assert_eq!(site_ref("shop.example:8443"), "shop.example:8443");
    assert_eq!(site_ref("code: abc123"), "code:abc123");
    assert_eq!(site_of("shop.example:80/10.0.0.1:80"), "shop.example:80");
}

#[test]
fn api_policy_routes_are_compared_as_stored_and_an_absent_digest_is_not_managed() {
    let mut site = shop();
    site["api_policy"]["routes"] = json!([
        { "method": "post", "path": "/users", "mode": "enforce" },
        { "method": "GET", "path": "/users", "mode": "observe" }
    ]);
    let doc = document(json!({ "apiVersion": API_VERSION, "sites": [site] }));
    let state = DesiredState::from_document(&doc).unwrap();
    let api = state.get(Kind::ApiPolicy, "shop.example:80").unwrap();
    assert_eq!(
        api["routes"],
        json!([ { "method": "POST", "path": "/users", "mode": "enforce" } ])
    );
    assert!(api.get("spec_sha256").is_none());

    let mut live = live_of(&doc);
    let object = live.objects.iter_mut().find(|o| o.kind == Kind::ApiPolicy).unwrap();
    object.value["spec_sha256"] = json!("ab".repeat(32));
    assert!(diff(&state, &live).in_sync());

    let mut site = shop();
    site["api_policy"]["spec_file"] = json!("openapi.yaml");
    let errors =
        DesiredState::from_document(&document(json!({ "apiVersion": API_VERSION, "sites": [site] }))).unwrap_err();
    assert!(errors[0].contains("spec_file"), "{errors:?}");
}

#[test]
fn semantic_rollout_counts_only_when_enforcing_and_documents_merge() {
    let state = desired(json!({
        "apiVersion": API_VERSION,
        "semantic_policy": [ { "family": "xss", "mode": "log_only", "rollout_bps": 9000 } ]
    }));
    assert_eq!(
        state.get(Kind::SemanticPolicy, "*/xss").unwrap()["rollout_bps"],
        json!(0)
    );

    let mut a = document(
        json!({ "apiVersion": API_VERSION, "metadata": { "name": "prod" }, "custom_rules": [ { "name": "a" } ] }),
    );
    let b = document(
        json!({ "apiVersion": API_VERSION, "metadata": { "revision": "abc" }, "custom_rules": [ { "name": "b" } ] }),
    );
    a.merge(b).unwrap();
    assert_eq!(a.custom_rules.as_ref().map(Vec::len), Some(2));
    assert_eq!(a.metadata.name.as_deref(), Some("prod"));
    assert_eq!(a.metadata.revision.as_deref(), Some("abc"));
    let other = document(json!({ "apiVersion": "prx-waf/v2" }));
    assert!(a.merge(other).is_err());
}

#[test]
fn unknown_fields_are_refused() {
    let result: Result<ConfigDocument, _> = serde_json::from_value(
        json!({ "apiVersion": API_VERSION, "sites": [ { "host": "a", "upstream": { "host": "b", "port": 1 }, "colour": 1 } ] }),
    );
    assert!(result.is_err());
}
