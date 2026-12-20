/// Serve the embedded Vue 3 admin UI from /ui/* (SPA with fallback to index.html)
/// with explicit cache-busting headers and build provenance (`X-PRX-Build-Id`).
use axum::{
    body::Body,
    http::{StatusCode, Uri, header},
    response::Response,
};
use rust_embed::RustEmbed;
use sha2::{Digest as _, Sha256};

#[derive(RustEmbed)]
#[folder = "../../web/admin-ui/dist/"]
struct Assets;

pub async fn static_handler(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let asset_path = path.strip_prefix("ui/").unwrap_or(path);
    let asset_path = if asset_path.is_empty() || asset_path == "ui" {
        "index.html"
    } else {
        asset_path
    };
    serve_asset(asset_path)
}

fn mime_for_path(path: &str) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or("");
    match ext {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn cache_control_for(path: &str) -> &'static str {
    if path == "index.html"
        || std::path::Path::new(path)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("html"))
    {
        "no-store, no-cache, must-revalidate"
    } else if path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    }
}

fn build_asset_response(path: &str, bytes: Vec<u8>) -> Response {
    let mime = mime_for_path(path);
    let digest = Sha256::digest(&bytes);
    let etag = format!("\"{}\"", hex::encode(digest.get(..12).unwrap_or(digest.as_slice())));
    let build_id = crate::build_info::build_id();
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .header(header::CACHE_CONTROL, cache_control_for(path))
        .header(header::ETAG, etag)
        .header("x-prx-build-id", build_id)
        .body(Body::from(bytes))
        .unwrap_or_else(|_| {
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Body::from("Failed to build response"))
                .unwrap_or_default()
        })
}

fn serve_asset(path: &str) -> Response {
    match Assets::get(path) {
        Some(content) => build_asset_response(path, content.data.into_owned()),
        None => match Assets::get("index.html") {
            Some(content) => build_asset_response("index.html", content.data.into_owned()),
            None => Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Body::from(
                    "Admin UI not found. Run: cd web/admin-ui && npm install && npm run build",
                ))
                .unwrap_or_default(),
        },
    }
}
