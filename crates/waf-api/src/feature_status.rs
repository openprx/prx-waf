//! The real status of unfinished features in API answers (A06).
//!
//! Status text comes from [`waf_common::features`], the one list the CLI and
//! the build manifest read too.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use waf_common::features::{FEATURES, Feature, feature};

/// `GET /api/system/features` — every feature that is not what its name
/// promises, with what it really does.
pub async fn list_features() -> Json<Value> {
    Json(json!({ "success": true, "data": FEATURES }))
}

/// The status object of `key`, for embedding in an answer; `null` for a key
/// that is not listed.
pub fn status_json(key: &str) -> Value {
    feature(key).map_or(Value::Null, |f| json!(f))
}

/// The refusal of a write that would store something the feature `key` never
/// applies: `422` with the reason and the feature's status. Nothing has been
/// stored when this is returned.
pub fn refuse(key: &str, what: &str) -> Response {
    let message = feature(key).map_or_else(
        || format!("{what} is refused: the feature is not available"),
        |f: &Feature| format!("{what} is refused, nothing was stored: {} {}", f.summary, f.next_step),
    );
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(json!({ "error": message, "feature": status_json(key) })),
    )
        .into_response()
}
