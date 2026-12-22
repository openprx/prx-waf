/// Statistics and analytics API handlers.
use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::{Query, State},
};
use serde::Deserialize;

use crate::authz::{Access, SiteFilter};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct TimeseriesQuery {
    pub host_code: Option<String>,
    /// Number of hours to look back (default 24)
    pub hours: Option<i64>,
}

/// GET /api/stats/overview
pub async fn stats_overview(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    let overview = state.db.get_stats_overview().await?;
    let process = waf_common::metrics::traffic_snapshot();
    let window = state.db.get_traffic_window_summary(24, None).await?;

    let served_sites = state.sites.router().list().len();
    let config_sites = state.sites.config_sites().len();
    let db_sites = usize::try_from(overview.hosts_count).unwrap_or(0);
    let effective_hosts_count = served_sites.max(db_sites);

    let total_requests_live = process.total_requests.max(state.total_requests());
    // Reconcile top-level totals from a single consistent window (never mix
    // allowed from one window and blocked from another).
    let (total_requests, total_allowed, total_blocked, window_scope) =
        if window.total_requests >= process.total_requests {
            (
                window.allowed_requests + window.blocked_requests,
                window.allowed_requests,
                window.blocked_requests,
                "window_24h",
            )
        } else {
            (
                process.allowed_requests + process.blocked_requests,
                process.allowed_requests,
                process.blocked_requests,
                "process_live",
            )
        };

    Ok(Json(serde_json::json!({
        "success": true,
        "data": {
            // Backward-compatible top-level fields backed by a single consistent window.
            "window_scope": window_scope,
            "total_requests": total_requests,
            "total_requests_db": window.total_requests,
            "total_requests_live": total_requests_live,
            "total_blocked": total_blocked,
            "total_allowed": total_allowed,
            "hosts_count": effective_hosts_count,
            // Separated dimensions so audit rows are never conflated with gateway traffic.
            "process_totals": process,
            "window_stats": window,
            "audit_events": {
                "blocked_events": overview.total_blocked,
                "recorded_requests": overview.total_requests,
            },
            "active_sites": {
                "served": served_sites,
                "config_file": config_sites,
                "database": db_sites,
            },
            "top_ips": overview.top_ips,
            "top_rules": overview.top_rules,
            "top_countries": overview.top_countries,
            "top_isps": overview.top_isps,
        }
    })))
}

/// GET /api/stats/timeseries
pub async fn stats_timeseries(
    State(state): State<Arc<AppState>>,
    Extension(access): Extension<Access>,
    Query(q): Query<TimeseriesQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    // A site-scoped caller asks for one of its sites (the authorizer checked
    // it); the series over every site is for a global role.
    if q.host_code.is_none() && access.sites() != SiteFilter::All {
        return Err(ApiError::BadRequest(
            "host_code is required for a site-scoped account".into(),
        ));
    }
    let hours = q.hours.unwrap_or(24).clamp(1, 720);
    let series = state.db.get_stats_timeseries(q.host_code.as_deref(), hours).await?;
    Ok(Json(serde_json::json!({ "success": true, "data": series })))
}

/// GET /api/stats/geo — `GeoIP` distribution of blocked requests
pub async fn stats_geo(State(state): State<Arc<AppState>>) -> ApiResult<Json<serde_json::Value>> {
    let geo = state.db.get_geo_stats().await?;
    Ok(Json(serde_json::json!({
        "success": true,
        "data": {
            "top_countries": geo.top_countries,
            "top_cities": geo.top_cities,
            "top_isps": geo.top_isps,
            "country_distribution": geo.country_distribution,
        }
    })))
}
