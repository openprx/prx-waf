//! Build identity and provenance: version, commit, release channel, dirty
//! state, and embedded Admin UI digest.

/// The workspace version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The commit the binary was built from (`unknown` when the build had
/// neither `.git` nor `PRX_WAF_GIT_SHA`). See `build.rs`.
pub const GIT_SHA: &str = env!("PRX_WAF_GIT_SHA");

/// Build channel: `release` when built from an exact `v*` tag, otherwise `next`.
pub const BUILD_CHANNEL: &str = env!("PRX_WAF_BUILD_CHANNEL");

/// Whether tracked files were modified when the binary was built.
pub const GIT_DIRTY: bool = matches!(env!("PRX_WAF_GIT_DIRTY").as_bytes(), b"true");

/// Deterministic digest of embedded `web/admin-ui/dist` assets (`unbuilt` when absent).
pub const UI_DIGEST: &str = env!("PRX_WAF_UI_DIGEST");

/// `GIT_SHA` when it names a commit.
#[must_use]
pub fn git_sha() -> Option<&'static str> {
    (GIT_SHA != "unknown").then_some(GIT_SHA)
}

/// Compact build identifier exposed in `X-PRX-Build-Id`, manifests, and UI.
#[must_use]
pub fn build_id() -> String {
    let short_sha = git_sha().map_or("unknown", |s| s.get(..12).unwrap_or(s));
    let short_ui = UI_DIGEST.get(..12).unwrap_or(UI_DIGEST);
    let dirty_suffix = if GIT_DIRTY { "-dirty" } else { "" };
    format!("{VERSION}-{BUILD_CHANNEL}-{short_sha}{dirty_suffix}-{short_ui}")
}
