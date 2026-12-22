use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::http::{
    HeaderValue, Method,
    header::{AUTHORIZATION, CONTENT_TYPE},
};
use axum::{
    Router, middleware,
    routing::{delete, get, post, put},
};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::trace::TraceLayer;
use tracing::{info, warn};

use crate::audit::audit_log_middleware;
use crate::auth::{login, logout, refresh_token, totp_disable, totp_reset, totp_setup, totp_status, totp_verify};
use crate::authz::authorize;
use crate::bot_patterns::{
    create_bot_pattern, delete_bot_pattern, list_bot_patterns, test_bot_pattern, update_bot_pattern,
};
use crate::cache_api::{cache_flush, cache_flush_host, cache_flush_key, cache_flush_tenant, cache_stats};
use crate::cluster::{cluster_status, generate_join_token, get_cluster_node, list_cluster_nodes, remove_cluster_node};
use crate::cluster_write::main_only_writes;
use crate::crowdsec::{
    crowdsec_stats, crowdsec_status, delete_crowdsec_decision, get_crowdsec_config, list_crowdsec_decisions,
    list_crowdsec_events, test_crowdsec_connection, update_crowdsec_config,
};
use crate::handlers::{
    convert_custom_rule_to_rhai, create_allow_ip, create_allow_url, create_block_ip, create_block_url,
    create_custom_rule, create_host, create_lb_backend, create_sensitive_pattern, delete_allow_ip, delete_allow_url,
    delete_block_ip, delete_block_url, delete_certificate, delete_custom_rule, delete_host, delete_lb_backend,
    delete_sensitive_pattern, dry_run_custom_rule, get_host, get_hotlink_config, get_status, list_allow_ips,
    list_allow_urls, list_attack_logs, list_block_ips, list_block_urls, list_certificates, list_custom_rule_revisions,
    list_custom_rules, list_host_conflicts, list_hosts, list_lb_backends, list_lb_backends_live, list_security_events,
    list_sensitive_patterns, pin_certificate, reload_rules, resolve_host_conflict, revoke_certificate,
    rollback_custom_rule, update_custom_rule, update_host, update_lb_backend, upgrade_status, upload_certificate,
    upsert_hotlink_config,
};
use crate::health::{health_check, readiness_check, readiness_detail, system_manifest};
use crate::middleware::require_auth;
use crate::notifications::{
    create_notification, delete_notification, list_notifications, notification_log, test_notification,
    update_notification,
};
use crate::observations::{list_observations, observation_stats};
/// Largest rule pack upload the route reads: the largest configurable
/// `[rule_packs] max_pack_bytes` (10 MiB) plus slack; the manager enforces
/// the configured limit.
const RULE_PACK_UPLOAD_MAX: usize = 10 * 1024 * 1024 + 64 * 1024;

/// Largest OpenAPI import the route reads: the largest configurable
/// `[api_security] max_spec_bytes` (16 MiB) as a JSON string, plus slack.
const API_SPEC_UPLOAD_MAX: usize = 2 * 16 * 1024 * 1024 + 64 * 1024;

use crate::plugins::{
    WASM_UPLOAD_MAX, delete_plugin, disable_plugin, enable_plugin, list_plugins, update_plugin, upload_plugin,
};
use crate::rules::{
    create_rule_override, delete_rule_override, list_rule_overrides, reload_rules_overrides, rules_registry,
    update_rule_override,
};
use crate::security::{admin_ip_check_middleware, list_audit_log, rate_limit_middleware, security_headers_middleware};
use crate::state::AppState;
use crate::static_files::static_handler;
use crate::stats::{stats_geo, stats_overview, stats_timeseries};
use crate::tunnels::{
    create_tunnel, delete_tunnel, disable_tunnel, enable_tunnel, list_tunnels, revoke_tunnel, ws_tunnel,
};
use crate::websocket::{ws_events, ws_logs};

/// Build the Axum router with all API routes
pub fn build_router(state: Arc<AppState>) -> Router {
    // Build CORS layer. When no origins are configured we do NOT broadcast an
    // `Access-Control-Allow-Origin` header, so browsers reject cross-origin
    // requests (secure default). Configure `security.cors_origins` to allow
    // specific admin front-end origins.
    let cors = if state.cors_origins.is_empty() {
        warn!(
            "No CORS origins configured (security.cors_origins is empty); cross-origin admin API \
             requests will be rejected. Set explicit origins to enable a browser front-end."
        );
        CorsLayer::new()
            .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS])
            .allow_headers([AUTHORIZATION, CONTENT_TYPE])
    } else {
        let origins: Vec<HeaderValue> = state
            .cors_origins
            .iter()
            .filter_map(|o| o.parse::<HeaderValue>().ok())
            .collect();
        CorsLayer::new()
            .allow_origin(AllowOrigin::list(origins))
            .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS])
            .allow_headers([AUTHORIZATION, CONTENT_TYPE])
    };

    // Global request body size limit (protects every route from OOM uploads).
    let global_body_limit = usize::try_from(state.security_config.max_request_body_bytes).unwrap_or(usize::MAX);

    // Public routes (no JWT). Guarded by the admin IP allowlist so that even the
    // auth endpoints are only reachable from permitted networks.
    let public_routes = Router::new()
        .route("/api/auth/login", post(login))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/refresh", post(refresh_token))
        // Single sign-on (C01): whether it is offered, start, finish.
        .route("/api/auth/oidc", get(crate::oidc::info))
        .route("/api/auth/oidc/start", post(crate::oidc::start))
        .route("/api/auth/oidc/callback", post(crate::oidc::callback))
        .layer(middleware::from_fn_with_state(state.clone(), admin_ip_check_middleware));

    // Health check — intentionally NOT behind the admin IP allowlist so external
    // load balancers / orchestrators can probe liveness.
    // Readiness (A10) sits beside it for the same reason and answers only
    // ready / not ready; the reasons are on the admin route below.
    let health_route = Router::new()
        .route("/health", get(health_check))
        .route("/ready", get(readiness_check))
        .route("/livez", get(crate::health::liveness_check))
        .route("/startupz", get(crate::health::startup_check))
        .route("/readyz", get(readiness_check));

    let protected_routes = protected_routes(&state);

    // WebSocket routes — protected by admin IP allowlist and rate limiting.
    // Auth is handled via query param inside each handler.
    let ws_routes = Router::new()
        .route("/ws/events", get(ws_events))
        .route("/ws/logs", get(ws_logs))
        .route("/ws/tunnel", get(ws_tunnel))
        .layer(middleware::from_fn_with_state(state.clone(), admin_ip_check_middleware))
        .layer(middleware::from_fn_with_state(state.clone(), rate_limit_middleware));

    // Serve the embedded Vue 3 admin UI at /ui/*
    let ui_routes = Router::new()
        .route("/ui", get(static_handler))
        .route("/ui/", get(static_handler))
        .route("/ui/{*path}", get(static_handler));

    Router::new()
        .merge(public_routes)
        .merge(health_route)
        .merge(protected_routes)
        .merge(ws_routes)
        .merge(ui_routes)
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(DefaultBodyLimit::max(global_body_limit))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Every authenticated API route with its middleware stack, without CORS,
/// tracing or the global body limit. `build_router` mounts it; an approved
/// request (`approvals`) is run through it.
fn protected_routes(state: &Arc<AppState>) -> Router<Arc<AppState>> {
    // ── Routes without an audit-layer row: reads, and the account
    // self-service writes, which audit themselves. What each needs is
    // declared in `authz::ROUTES`. ──
    let readonly_routes = Router::new()
        .route("/api/hosts", get(list_hosts))
        .route("/api/hosts/conflicts", get(list_host_conflicts))
        .route("/api/hosts/{id}", get(get_host))
        .route("/api/allow-ips", get(list_allow_ips))
        .route("/api/block-ips", get(list_block_ips))
        .route("/api/allow-urls", get(list_allow_urls))
        .route("/api/block-urls", get(list_block_urls))
        .route("/api/attack-logs", get(list_attack_logs))
        .route("/api/security-events", get(list_security_events))
        .route("/api/observations", get(list_observations))
        .route("/api/observations/stats", get(observation_stats))
        // API contract (C02): reads.
        .route("/api/api-security", get(crate::api_security::list_sites))
        .route("/api/api-security/{host_code}", get(crate::api_security::get_site))
        .route(
            "/api/api-security/{host_code}/versions",
            get(crate::api_security::list_versions),
        )
        .route("/api/api-security/{host_code}/specs", get(crate::api_security::list_specs))
        .route(
            "/api/api-security/{host_code}/specs/{id}",
            get(crate::api_security::get_spec),
        )
        .route(
            "/api/api-security/{host_code}/inventory",
            get(crate::api_security::inventory),
        )
        // Assisted tuning (C06): reads.
        .route("/api/tuning/suggestions", get(crate::tuning::list_suggestions))
        .route("/api/tuning/effectiveness", get(crate::tuning::effectiveness))
        .route("/api/tuning/suggestions/{id}", get(crate::tuning::get_suggestion))
        // Semantic policy tuning (B05): reads.
        .route("/api/semantic-policy", get(crate::semantic_policy::get_policy))
        .route("/api/semantic-policy/versions", get(crate::semantic_policy::list_versions))
        .route("/api/semantic-policy/hits", get(crate::semantic_policy::list_hits))
        .route("/api/semantic-policy/summary", get(crate::semantic_policy::hit_summary))
        .route("/api/status", get(get_status))
        // What the unfinished features really do (A06).
        .route("/api/system/features", get(crate::feature_status::list_features))
        .route("/api/custom-rules", get(list_custom_rules))
        .route("/api/custom-rules/{id}/revisions", get(list_custom_rule_revisions))
        .route("/api/sensitive-patterns", get(list_sensitive_patterns))
        .route("/api/hotlink-config", get(get_hotlink_config))
        .route("/api/lb-backends", get(list_lb_backends))
        .route("/api/lb-backends/live", get(list_lb_backends_live))
        .route("/api/certificates", get(list_certificates))
        .route("/api/stats/overview", get(stats_overview))
        .route("/api/stats/timeseries", get(stats_timeseries))
        .route("/api/stats/geo", get(stats_geo))
        .route("/api/plugins", get(list_plugins))
        .route("/api/tunnels", get(list_tunnels))
        .route("/api/cache/stats", get(cache_stats))
        .route("/api/cluster/status", get(cluster_status))
        .route("/api/cluster/leader", get(crate::cluster::cluster_leader))
        .route("/api/cluster/quotas", get(crate::rate_limits::cluster_quota_status))
        .route("/api/cluster/policy", get(crate::cluster_policy::policy_status))
        .route("/api/cluster/policy/outbox", get(crate::cluster_policy::list_policy_outbox))
        .route(
            "/api/cluster/policy/{kind}/rollback-preview",
            get(crate::cluster_policy::rollback_policy_preview),
        )
        .route("/api/cluster/nodes", get(list_cluster_nodes))
        .route("/api/cluster/nodes/{id}", get(get_cluster_node))
        .route("/api/crowdsec/status", get(crowdsec_status))
        .route("/api/crowdsec/decisions", get(list_crowdsec_decisions))
        .route("/api/crowdsec/config", get(get_crowdsec_config))
        .route("/api/crowdsec/stats", get(crowdsec_stats))
        .route("/api/crowdsec/events", get(list_crowdsec_events))
        // Self-service two-factor management — operates on the caller's own
        // account (identified by the JWT subject), so it only requires login.
        .route("/api/account/totp", get(totp_status))
        .route("/api/account/totp/setup", post(totp_setup))
        .route("/api/account/totp/verify", post(totp_verify))
        .route("/api/account/totp/cancel", post(crate::auth::totp_cancel))
        .route("/api/account/totp/disable", post(totp_disable))
        // C01: the caller, the permission matrix, one's own password, and
        // the approvals (each handler checks the right to decide).
        .route("/api/auth/me", get(crate::users::me))
        .route("/api/access/matrix", get(crate::authz::matrix))
        .route("/api/account/password", post(crate::users::change_password))
        .route("/api/teams", get(crate::users::list_teams))
        .route("/api/approvals", get(crate::approvals::list_approvals))
        .route("/api/approvals/{id}/approve", post(crate::approvals::approve))
        .route("/api/approvals/{id}/reject", post(crate::approvals::reject))
        .route("/api/approvals/{id}/cancel", post(crate::approvals::cancel))
        // Unified change receipts across restarts and cluster nodes.
        .route("/api/operations", get(crate::operations::list_operations))
        .route("/api/operations/{id}", get(crate::operations::get_operation))
        // A09: the account writes above are refused on a cluster worker like
        // every admin write below; reads pass.
        .route_layer(middleware::from_fn_with_state(
            state.cluster_state.clone(),
            main_only_writes,
        ))
        // C01: every route's declared permission and site, after the
        // cluster write guard is decided against (outermost of the two).
        .route_layer(middleware::from_fn_with_state(state.clone(), authorize));

    // ── Audited routes: every mutation and the sensitive reads ──
    let admin_routes = Router::new()
        // Who changed the WAF's own configuration, from where, and whether they
        // were allowed to. Admin-only rather than read-only: it is a roster of
        // administrator usernames and their source addresses, which is exactly
        // what an attacker who has taken a low-privilege account wants next. It
        // sat in the read-only group while it was still returning nothing.
        .route("/api/audit-log", get(list_audit_log))
        // Hosts
        .route("/api/hosts", post(create_host))
        .route("/api/hosts/conflicts/{id}/resolve", post(resolve_host_conflict))
        .route("/api/hosts/{id}", put(update_host).delete(delete_host))
        // Rate-limit policies of a site (B06). Reads are admin-only too: they
        // map where the limits are and list API key digests. The list names
        // each site's source; a config-file site is read-only.
        .route("/api/rate-limits", get(crate::rate_limits::list_rate_limit_sites))
        .route(
            "/api/rate-limits/{host_code}",
            get(crate::rate_limits::get_rate_limits).put(crate::rate_limits::put_rate_limits),
        )
        .route(
            "/api/rate-limits/{host_code}/preview",
            post(crate::rate_limits::preview_rate_limits),
        )
        // Interactive challenge settings of a site (B07).
        .route(
            "/api/challenge/{host_code}",
            get(crate::challenge::get_challenge).put(crate::challenge::put_challenge),
        )
        .route(
            "/api/challenge/{host_code}/stats",
            get(crate::challenge::get_challenge_stats),
        )
        // IP / URL lists
        .route("/api/allow-ips", post(create_allow_ip))
        .route("/api/allow-ips/{id}", delete(delete_allow_ip))
        .route("/api/block-ips", post(create_block_ip))
        .route("/api/block-ips/{id}", delete(delete_block_ip))
        .route("/api/allow-urls", post(create_allow_url))
        .route("/api/allow-urls/{id}", delete(delete_allow_url))
        .route("/api/block-urls", post(create_block_url))
        .route("/api/block-urls/{id}", delete(delete_block_url))
        // Rule reload
        .route("/api/reload", post(reload_rules))
        // Custom rules
        .route("/api/custom-rules", post(create_custom_rule))
        // Validate and evaluate a rule against a sample request; stores nothing.
        .route("/api/custom-rules/dry-run", post(dry_run_custom_rule))
        .route("/api/custom-rules/convert-to-rhai", post(convert_custom_rule_to_rhai))
        .route("/api/custom-rules/{id}", put(update_custom_rule).delete(delete_custom_rule))
        .route("/api/custom-rules/{id}/rollback", post(rollback_custom_rule))
        // Bot detection patterns — reads are admin-only too, deliberately: the
        // list is a detection signature set plus every whitelist that lets a
        // request skip bot detection, which is an evasion recipe in the hands of
        // a compromised low-privilege account. See `bot_patterns.rs`.
        .route("/api/bot-patterns", get(list_bot_patterns).post(create_bot_pattern))
        .route("/api/bot-patterns/test", get(test_bot_pattern))
        .route(
            "/api/bot-patterns/{id}",
            put(update_bot_pattern).delete(delete_bot_pattern),
        )
        // OWASP CRS rule registry and the per-rule override layer. Admin-only
        // for reads as well: the registry is an inventory of what this WAF
        // inspects, and the override list is a map of the rules an operator has
        // switched off. See `rules.rs`.
        .route("/api/rules/registry", get(rules_registry))
        // Readiness with its reasons: the rule pack's path, digest, status and
        // problems, and the database. Admin-only, like the registry.
        .route("/api/system/readiness", get(readiness_detail))
        // Version, commit, rule counts and feature status (A01).
        .route("/api/system/manifest", get(system_manifest))
        .route("/api/system/upgrade-status", get(upgrade_status))
        // Storage capacity estimate and event export (B09). The export is
        // audit-logged by its handler: a GET is not seen by the audit layer.
        .route("/api/system/storage/capacity", get(crate::storage_ops::capacity))
        .route("/api/storage/export", get(crate::storage_ops::export))
        // Deletion by request and the deletion ledger (C04).
        .route("/api/storage/erase", post(crate::storage_ops::erase))
        .route("/api/storage/deletions", get(crate::storage_ops::list_deletions))
        .route("/api/rules/reload", post(reload_rules_overrides))
        .route(
            "/api/rules/overrides",
            get(list_rule_overrides).post(create_rule_override),
        )
        .route(
            "/api/rules/overrides/{id}",
            put(update_rule_override).delete(delete_rule_override),
        )
        // Sensitive patterns
        .route("/api/sensitive-patterns", post(create_sensitive_pattern))
        .route("/api/sensitive-patterns/{id}", delete(delete_sensitive_pattern))
        // Hotlink config
        .route("/api/hotlink-config", post(upsert_hotlink_config))
        // LB backends
        .route("/api/lb-backends", post(create_lb_backend))
        .route(
            "/api/lb-backends/{id}",
            put(update_lb_backend).delete(delete_lb_backend),
        )
        // Certificates
        .route("/api/certificates", post(upload_certificate))
        .route("/api/certificates/{id}", delete(delete_certificate))
        .route("/api/certificates/{id}/revoke", post(revoke_certificate))
        .route("/api/certificates/{id}/pin", post(pin_certificate))
        // Notifications — reads are admin-only too: even with credentials
        // redacted, a channel row exposes the alerting topology (webhook
        // endpoints, Telegram chat IDs, SMTP relays and recipients), which is
        // reconnaissance material for anyone planning to evade or flood alerts.
        .route(
            "/api/notifications",
            get(list_notifications).post(create_notification),
        )
        .route("/api/notifications/log", get(notification_log))
        .route(
            "/api/notifications/log/{id}/replay",
            post(crate::notifications::replay_notification),
        )
        .route(
            "/api/notifications/{id}",
            put(update_notification).delete(delete_notification),
        )
        .route("/api/notifications/{id}/test", post(test_notification))
        // WASM Plugins — upload route gets a dedicated, larger body limit.
        .route(
            "/api/plugins",
            post(upload_plugin).layer(DefaultBodyLimit::max(WASM_UPLOAD_MAX + 1024 * 1024)),
        )
        .route(
            "/api/plugins/{id}",
            put(update_plugin).delete(delete_plugin),
        )
        .route("/api/plugins/{id}/enable", post(enable_plugin))
        .route("/api/plugins/{id}/disable", post(disable_plugin))
        // Tunnels
        .route("/api/tunnels", post(create_tunnel))
        .route("/api/tunnels/{id}", delete(delete_tunnel))
        .route("/api/tunnels/{id}/enable", post(enable_tunnel))
        .route("/api/tunnels/{id}/disable", post(disable_tunnel))
        .route("/api/tunnels/{id}/revoke", post(revoke_tunnel))
        // Multi-tenant lifecycle & isolation
        .route(
            "/api/tenants",
            get(crate::tenants::list_tenants).post(crate::tenants::create_tenant),
        )
        .route(
            "/api/tenants/migration-check",
            get(crate::tenants::tenant_migration_check),
        )
        .route(
            "/api/tenants/{id}",
            get(crate::tenants::get_tenant)
                .put(crate::tenants::update_tenant)
                .delete(crate::tenants::delete_tenant),
        )
        .route(
            "/api/tenants/{id}/members",
            get(crate::tenants::list_tenant_members).post(crate::tenants::upsert_tenant_member),
        )
        .route(
            "/api/tenants/{id}/members/{user_id}",
            delete(crate::tenants::remove_tenant_member),
        )
        // Cache flush
        .route("/api/cache", delete(cache_flush))
        .route("/api/cache/host/{host}", delete(cache_flush_host))
        .route("/api/cache/tenant/{tenant_id}", delete(cache_flush_tenant))
        .route("/api/cache/key", delete(cache_flush_key))
        // Signed CRS rule packs (B03). The upload route takes a pack up to
        // the largest configurable size; the manager enforces the configured
        // one.
        .route(
            "/api/rule-packs",
            get(crate::rule_packs::list_rule_packs)
                .post(crate::rule_packs::upload_rule_pack)
                .layer(DefaultBodyLimit::max(RULE_PACK_UPLOAD_MAX)),
        )
        .route("/api/rule-packs/{digest}", get(crate::rule_packs::get_rule_pack))
        .route("/api/rule-packs/fetch", post(crate::rule_packs::fetch_rule_pack))
        .route("/api/rule-packs/reload", post(crate::rule_packs::reload_rule_pack))
        .route("/api/rule-packs/rollback", post(crate::rule_packs::rollback_rule_pack))
        .route("/api/rule-packs/canary/promote", post(crate::rule_packs::promote_canary))
        .route("/api/rule-packs/canary/abort", post(crate::rule_packs::abort_canary))
        .route(
            "/api/rule-packs/sources",
            get(crate::rule_packs::list_rule_pack_sources).post(crate::rule_packs::add_rule_pack_source),
        )
        .route(
            "/api/rule-packs/sources/{name}",
            delete(crate::rule_packs::remove_rule_pack_source),
        )
        .route(
            "/api/rule-packs/{digest}/approve",
            post(crate::rule_packs::approve_rule_pack),
        )
        .route("/api/rule-packs/{digest}/canary", post(crate::rule_packs::canary_rule_pack))
        // Cluster management
        .route("/api/cluster/token", post(generate_join_token))
        .route("/api/cluster/nodes/remove", post(remove_cluster_node))
        .route(
            "/api/cluster/policy/reconcile",
            post(crate::cluster_policy::reconcile_policy_outbox),
        )
        .route(
            "/api/cluster/policy/{kind}/rollback",
            post(crate::cluster_policy::rollback_policy),
        )
        // Declarative configuration (C03): the live state as a document and
        // as objects, a plan for a supplied document, the applied revisions
        // and the drift of the newest one.
        .route("/api/config/export", get(crate::config_state::export))
        .route("/api/config/diff", post(crate::config_state::diff_document))
        .route("/api/config/drift", get(crate::config_state::drift))
        .route(
            "/api/config/revisions",
            get(crate::config_state::list_revisions).post(crate::config_state::record_revision),
        )
        // Semantic policy tuning (B05): labels, the replay preview, staged
        // enablement and rollback.
        .route(
            "/api/semantic-policy/hits/{id}/label",
            put(crate::semantic_policy::label_hit).delete(crate::semantic_policy::unlabel_hit),
        )
        .route("/api/semantic-policy/preview", post(crate::semantic_policy::preview))
        .route("/api/semantic-policy/stage", post(crate::semantic_policy::stage))
        .route("/api/semantic-policy/pause", post(crate::semantic_policy::pause))
        .route("/api/semantic-policy/rollback", post(crate::semantic_policy::rollback))
        // API contract (C02): import, modes, rollback. The import routes take
        // a document up to the largest configurable `max_spec_bytes`; the
        // handler enforces the configured one.
        .route(
            "/api/api-security/{host_code}/specs",
            post(crate::api_security::import_spec).layer(DefaultBodyLimit::max(API_SPEC_UPLOAD_MAX)),
        )
        .route(
            "/api/api-security/{host_code}/specs/validate",
            post(crate::api_security::validate_spec).layer(DefaultBodyLimit::max(API_SPEC_UPLOAD_MAX)),
        )
        .route("/api/api-security/{host_code}/activate", post(crate::api_security::activate))
        .route("/api/api-security/{host_code}/modes", post(crate::api_security::set_modes))
        .route("/api/api-security/{host_code}/enforce", post(crate::api_security::enforce))
        .route("/api/api-security/{host_code}/rollback", post(crate::api_security::rollback))
        // Assisted tuning (C06): run, decide, and label events.
        .route("/api/tuning/generate", post(crate::tuning::generate_now))
        .route("/api/tuning/suggestions/{id}/apply", post(crate::tuning::apply))
        .route("/api/tuning/suggestions/{id}/dismiss", post(crate::tuning::dismiss))
        .route("/api/tuning/suggestions/{id}/revert", post(crate::tuning::revert))
        .route(
            "/api/security-events/{id}/label",
            put(crate::tuning::label_event).delete(crate::tuning::unlabel_event),
        )
        // CrowdSec management
        .route("/api/crowdsec/decisions/{id}", delete(delete_crowdsec_decision))
        .route("/api/crowdsec/test", post(test_crowdsec_connection))
        .route("/api/crowdsec/config", put(update_crowdsec_config))
        // Recovery: clear another account's second factor (audited as totp_reset).
        .route("/api/admin/users/totp-reset", post(totp_reset))
        // Accounts and teams (C01).
        .route(
            "/api/users",
            get(crate::users::list_users).post(crate::users::create_user),
        )
        .route(
            "/api/users/{id}",
            put(crate::users::update_user).delete(crate::users::delete_user),
        )
        .route("/api/users/{id}/password", post(crate::users::reset_password))
        .route("/api/teams", post(crate::users::create_team))
        .route(
            "/api/teams/{id}",
            put(crate::users::update_team).delete(crate::users::delete_team),
        )
        .route(
            "/api/teams/{id}/members/{user_id}",
            put(crate::users::put_member).delete(crate::users::delete_member),
        )
        .route(
            "/api/teams/{id}/sites/{host_code}",
            put(crate::users::put_site).delete(crate::users::delete_site),
        )
        // A09: on a cluster node that is not the Main every write here is
        // refused (409, naming the Main) after the authorizer, so the caller
        // must hold the route's right to learn the cluster layout. See
        // `cluster_write`.
        .route_layer(middleware::from_fn_with_state(
            state.cluster_state.clone(),
            main_only_writes,
        ))
        // C01: the route's declared permission and site (`authz::ROUTES`),
        // after require_auth (which injects Claims), before the handler.
        .route_layer(middleware::from_fn_with_state(state.clone(), authorize))
        // Audit trail wraps the admin gate, so a *refused* mutation is recorded
        // too — the row a review most wants is the one where someone tried.
        .route_layer(middleware::from_fn_with_state(state.clone(), audit_log_middleware));

    // Protected API routes: merge the two groups, then apply the shared
    // middleware stack. Execution order for a request is:
    //   rate_limit → admin_ip → require_auth (injects Claims) → audit* → authorize → main_only_writes → handler
    // (*audit only on admin_routes via the route_layer above.)
    admin_routes
        .merge(readonly_routes)
        .layer(middleware::from_fn_with_state(state.clone(), require_auth))
        .layer(middleware::from_fn_with_state(state.clone(), admin_ip_check_middleware))
        .layer(middleware::from_fn_with_state(state.clone(), rate_limit_middleware))
}

/// [`protected_routes`] with its state, for running an approved request.
pub fn protected_router(state: Arc<AppState>) -> Router {
    protected_routes(&state).with_state(state)
}

/// Start the management API server
pub async fn start_api_server(listen_addr: &str, state: Arc<AppState>) -> anyhow::Result<()> {
    let addr: SocketAddr = listen_addr.parse()?;
    let app = build_router(state);

    info!("Management API listening on {}", addr);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;

    Ok(())
}
