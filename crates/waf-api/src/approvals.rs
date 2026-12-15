//! Two-person approval of high-risk admin changes (C01).
//!
//! A route tagged with an `[approvals]` action (see `authz::ROUTES`) is not
//! executed when an account calls it. The request (method, path, body) is
//! stored and answered with `202` and the approval record. A **different**
//! account that holds the same right on the same site approves it with
//! `POST /api/approvals/{id}/approve`; the stored request then runs at once,
//! through the whole API stack, as its requester, whose rights are checked
//! again at that moment. Each step writes an `audit_log` row:
//! `approval.request`, `approval.approve` / `approval.reject` /
//! `approval.cancel`, `approval.execute`, plus the executed call's own row.
//!
//! The executed request carries the `x-prx-approval` header. The authorizer
//! lets a request with that header through only when the approval is
//! `approved`, unexpired, was requested by the caller, and is this exact
//! method, path and body; it is then marked executed, so it runs once.
//! When the run at approval time was refused before it reached the
//! authorizer (an address allowlist, a rate limit), the approval stays
//! `approved` and the requester may send the request again with the header.
//! A run that reached the handler is final: `executed`, or `failed` with the
//! status it answered.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::Extension;
use axum::Json;
use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{Request, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use tracing::warn;
use uuid::Uuid;
use waf_storage::{Approval, NewApproval};

use crate::auth::{Claims, generate_access_token_for};
use crate::authz::{APPROVAL_HEADER, Grants, grants_of, route_rule};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// How long the token minted to run an approved request lives.
const EXECUTION_TOKEN_SECS: i64 = 120;
/// Most approvals one list answer returns.
const LIST_LIMIT: i64 = 200;

/// A request the authorizer holds for approval.
pub struct Held<'a> {
    pub action: &'static str,
    pub route: &'static str,
    pub site: Option<&'a str>,
    pub grants: &'a Grants,
    pub body: &'a [u8],
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn client_ip(req: &Request<Body>) -> Option<String> {
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| waf_common::net::canonicalize_client_ip(ci.0.ip()).to_string())
}

fn refuse(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "success": false, "error": message }))).into_response()
}

async fn audit(state: &AppState, actor: &str, action: &str, approval: &Approval, detail: Value, ip: Option<&str>) {
    if let Err(e) = state
        .db
        .create_site_audit_log(
            Some(actor),
            action,
            Some("approval"),
            Some(&approval.id.to_string()),
            Some(detail),
            ip,
            approval.host_code.as_deref(),
        )
        .await
    {
        warn!(action, "audit_log write failed: {e}");
    }
}

/// Whether a request of the gated `action` changes nothing.
///
/// Such a request runs at once without an approval: an erasure dry run, or an
/// erasure the handler refuses anyway. Decided with the handler's own parsing
/// of the body.
#[must_use]
pub fn changes_nothing(action: &str, body: &[u8]) -> bool {
    match action {
        "storage.erase" => crate::storage_ops::EraseRequest::deletes_nothing(body),
        _ => false,
    }
}

/// Hold a request for approval, or run an approved one.
pub async fn gate(state: &AppState, held: Held<'_>, req: Request<Body>, next: Next) -> Response {
    let method = req.method().as_str().to_owned();
    let path = req
        .uri()
        .path_and_query()
        .map_or_else(|| req.uri().path().to_owned(), |pq| pq.as_str().to_owned());
    let body_sha256 = sha256_hex(held.body);
    let ip = client_ip(&req);

    if let Some(value) = req.headers().get(APPROVAL_HEADER) {
        let Some(id) = value.to_str().ok().and_then(|v| Uuid::parse_str(v.trim()).ok()) else {
            return refuse(StatusCode::BAD_REQUEST, "x-prx-approval is not an approval id");
        };
        return match state
            .db
            .consume_approval(id, held.grants.user_id, &method, &path, &body_sha256)
            .await
        {
            Ok(true) => {
                let response = next.run(req).await;
                let status = response.status().as_u16();
                if let Err(e) = state.db.finish_approval(id, status).await {
                    warn!("could not record the result of approval {id}: {e}");
                }
                if let Ok(Some(approval)) = state.db.get_approval(id).await {
                    audit(
                        state,
                        &held.grants.username,
                        "approval.execute",
                        &approval,
                        json!({ "action": approval.action, "status": status }),
                        ip.as_deref(),
                    )
                    .await;
                }
                response
            }
            Ok(false) => refuse(
                StatusCode::CONFLICT,
                "No approved request of yours matches this one (it may be pending, used, expired or different)",
            ),
            Err(e) => {
                warn!("could not read approval {id}: {e}");
                refuse(StatusCode::SERVICE_UNAVAILABLE, "Approval data unavailable")
            }
        };
    }

    let Ok(body) = std::str::from_utf8(held.body) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "A request that needs approval must have a UTF-8 body",
        );
    };
    let ttl = chrono::Duration::hours(i64::from(state.governance.approvals.ttl_hours));
    let new = NewApproval {
        action: held.action,
        method: &method,
        path: &path,
        route: held.route,
        host_code: held.site,
        body: (!body.is_empty()).then_some(body),
        body_sha256: &body_sha256,
        requested_by: held.grants.user_id,
        requested_by_name: &held.grants.username,
        requested_ip: ip.as_deref(),
        expires_at: Utc::now() + ttl,
    };
    match state.db.create_approval(&new).await {
        Ok(approval) => {
            audit(
                state,
                &held.grants.username,
                "approval.request",
                &approval,
                json!({ "action": approval.action, "method": approval.method, "path": approval.path }),
                ip.as_deref(),
            )
            .await;
            (
                StatusCode::ACCEPTED,
                Json(json!({
                    "success": true,
                    "approval_required": true,
                    "message": "This change needs a second person's approval; it was stored and not applied.",
                    "data": approval,
                })),
            )
                .into_response()
        }
        Err(e) => {
            warn!("could not store an approval request: {e}");
            refuse(StatusCode::SERVICE_UNAVAILABLE, "Approval data unavailable")
        }
    }
}

/// Whether `grants` may approve or reject `approval`: another account that
/// holds the route's permission on the same site.
#[must_use]
pub fn may_decide(grants: &Grants, approval: &Approval) -> bool {
    grants.user_id != approval.requested_by
        && route_rule(&approval.method, &approval.route)
            .is_some_and(|rule| grants.allows(rule.permission, approval.host_code.as_deref()))
}

/// Run an approved request through the API as its requester; the HTTP
/// status it answered with.
async fn execute(state: &Arc<AppState>, approval: &Approval) -> ApiResult<u16> {
    let requester = state
        .db
        .get_admin_user_by_id(approval.requested_by)
        .await?
        .ok_or_else(|| ApiError::Conflict("the requester no longer exists".into()))?;
    let token = generate_access_token_for(
        requester.id,
        &requester.username,
        &requester.role,
        &state.jwt_secret,
        chrono::Duration::seconds(EXECUTION_TOKEN_SECS),
    )
    .map_err(ApiError::Internal)?;
    let mut req = Request::builder()
        .method(approval.method.as_str())
        .uri(approval.path.as_str())
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(APPROVAL_HEADER, approval.id.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(approval.body.clone().unwrap_or_default()))
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("rebuilding the approved request failed: {e}")))?;
    let ip = approval
        .requested_ip
        .as_deref()
        .and_then(|ip| ip.parse::<IpAddr>().ok())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    req.extensions_mut().insert(ConnectInfo(SocketAddr::new(ip, 0)));
    let response = crate::server::protected_router(Arc::clone(state))
        .oneshot(req)
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("running the approved request failed: {e}")))?;
    Ok(response.status().as_u16())
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub status: Option<String>,
}

/// `GET /api/approvals?status=`: the approvals the caller requested or may
/// decide, newest first.
pub async fn list_approvals(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    Query(q): Query<ListQuery>,
) -> Result<Json<Value>, Response> {
    let grants = grants_of(&state, &claims).await?;
    let rows = state
        .db
        .list_approvals(q.status.as_deref().filter(|s| !s.is_empty()), LIST_LIMIT)
        .await
        .map_err(|e| ApiError::from(e).into_response())?;
    let data: Vec<Value> = rows
        .into_iter()
        .filter(|a| a.requested_by == grants.user_id || may_decide(&grants, a))
        .map(|a| {
            let decidable = a.status == "pending" && may_decide(&grants, &a);
            let mut v = serde_json::to_value(&a).unwrap_or(Value::Null);
            if let Some(obj) = v.as_object_mut() {
                obj.insert("may_decide".into(), Value::Bool(decidable));
            }
            v
        })
        .collect();
    Ok(Json(json!({ "success": true, "data": data })))
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionBody {
    #[serde(default)]
    pub note: Option<String>,
}

fn peer_ip(addr: SocketAddr) -> String {
    waf_common::net::canonicalize_client_ip(addr.ip()).to_string()
}

/// The optional note of a decision; an empty body is no note.
fn note_of(body: &[u8]) -> Result<Option<String>, Response> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    serde_json::from_slice::<DecisionBody>(body)
        .map(|b| b.note)
        .map_err(|_| refuse(StatusCode::BAD_REQUEST, "The body must be JSON: {\"note\": \"...\"}"))
}

async fn decide(
    state: &Arc<AppState>,
    claims: &Claims,
    id: Uuid,
    approve: bool,
    note: Option<String>,
    ip: Option<String>,
) -> Result<Json<Value>, Response> {
    let grants = grants_of(state, claims).await?;
    let approval = state
        .db
        .get_approval(id)
        .await
        .map_err(|e| ApiError::from(e).into_response())?
        .ok_or_else(|| ApiError::NotFound(format!("Approval {id} not found")).into_response())?;
    if approval.requested_by == grants.user_id {
        return Err(refuse(
            StatusCode::FORBIDDEN,
            "A request must be approved or rejected by a different account",
        ));
    }
    if !may_decide(&grants, &approval) {
        return Err(refuse(StatusCode::FORBIDDEN, "You may not decide this request"));
    }
    if approval.status != "pending" {
        return Err(refuse(
            StatusCode::CONFLICT,
            &format!("The request is {}, not pending", approval.status),
        ));
    }
    let note = note.map(|n| n.chars().take(1000).collect::<String>());
    let decided = state
        .db
        .decide_approval(id, grants.user_id, &grants.username, approve, note.as_deref())
        .await
        .map_err(|e| ApiError::from(e).into_response())?
        .ok_or_else(|| refuse(StatusCode::CONFLICT, "The request is no longer pending"))?;
    audit(
        state,
        &grants.username,
        if approve { "approval.approve" } else { "approval.reject" },
        &decided,
        json!({ "action": decided.action, "requested_by": decided.requested_by_name, "note": note }),
        ip.as_deref(),
    )
    .await;
    if !approve {
        return Ok(Json(json!({ "success": true, "data": decided })));
    }
    let status = match execute(state, &decided).await {
        Ok(status) => Some(status),
        Err(e) => {
            warn!("approval {id} was approved but could not run: {e}");
            if let Err(e) = state.db.finish_approval(id, 500).await {
                warn!("could not record the result of approval {id}: {e}");
            }
            None
        }
    };
    let latest = state
        .db
        .get_approval(id)
        .await
        .map_err(|e| ApiError::from(e).into_response())?
        .unwrap_or(decided);
    Ok(Json(
        json!({ "success": true, "data": latest, "result_status": status }),
    ))
}

/// `POST /api/approvals/{id}/approve`: approve and run the request.
pub async fn approve(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(id): Path<Uuid>,
    body: axum::body::Bytes,
) -> Result<Json<Value>, Response> {
    let note = note_of(&body)?;
    decide(&state, &claims, id, true, note, Some(peer_ip(addr))).await
}

/// `POST /api/approvals/{id}/reject`.
pub async fn reject(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(id): Path<Uuid>,
    body: axum::body::Bytes,
) -> Result<Json<Value>, Response> {
    let note = note_of(&body)?;
    decide(&state, &claims, id, false, note, Some(peer_ip(addr))).await
}

/// `POST /api/approvals/{id}/cancel`: the requester withdraws a request.
pub async fn cancel(
    State(state): State<Arc<AppState>>,
    Extension(claims): Extension<Claims>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, Response> {
    let grants = grants_of(&state, &claims).await?;
    let cancelled = state
        .db
        .cancel_approval(id, grants.user_id)
        .await
        .map_err(|e| ApiError::from(e).into_response())?
        .ok_or_else(|| refuse(StatusCode::CONFLICT, "No open request of yours has this id"))?;
    audit(
        &state,
        &grants.username,
        "approval.cancel",
        &cancelled,
        json!({ "action": cancelled.action }),
        Some(peer_ip(addr).as_str()),
    )
    .await;
    Ok(Json(json!({ "success": true, "data": cancelled })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use crate::authz::Role;

    fn approval(method: &str, route: &str, site: Option<&str>, requester: Uuid) -> Approval {
        Approval {
            id: Uuid::new_v4(),
            action: "site.delete".into(),
            method: method.into(),
            path: "/x".into(),
            route: route.into(),
            host_code: site.map(str::to_owned),
            body: None,
            body_sha256: sha256_hex(b""),
            requested_by: requester,
            requested_by_name: "alice".into(),
            requested_ip: None,
            status: "pending".into(),
            decided_by: None,
            decided_by_name: None,
            decided_at: None,
            decision_note: None,
            result_status: None,
            executed_at: None,
            created_at: Utc::now(),
            expires_at: Utc::now(),
        }
    }

    fn grants(global: Option<Role>, sites: &[(&str, Role)]) -> Grants {
        Grants {
            user_id: Uuid::new_v4(),
            username: "bob".into(),
            global,
            sites: sites
                .iter()
                .map(|(s, r)| ((*s).to_owned(), *r))
                .collect::<BTreeMap<_, _>>(),
        }
    }

    #[test]
    fn the_requester_never_decides_its_own_request() {
        let g = grants(Some(Role::Admin), &[]);
        let a = approval("DELETE", "/api/hosts/{id}", Some("shop"), g.user_id);
        assert!(!may_decide(&g, &a));
    }

    #[test]
    fn a_decider_needs_the_routes_right_on_the_same_site() {
        let requester = Uuid::new_v4();
        let a = approval("DELETE", "/api/hosts/{id}", Some("shop"), requester);
        assert!(may_decide(&grants(Some(Role::Admin), &[]), &a));
        assert!(may_decide(&grants(None, &[("shop", Role::SiteAdmin)]), &a));
        assert!(!may_decide(&grants(None, &[("shop", Role::Operator)]), &a));
        assert!(!may_decide(&grants(None, &[("blog", Role::SiteAdmin)]), &a));
        let user = approval("PUT", "/api/users/{id}", None, requester);
        assert!(!may_decide(&grants(Some(Role::SiteAdmin), &[]), &user));
        assert!(may_decide(&grants(Some(Role::Admin), &[]), &user));
        let unknown = approval("PUT", "/api/nothing", None, requester);
        assert!(!may_decide(&grants(Some(Role::Admin), &[]), &unknown));
    }
}
