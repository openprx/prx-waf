//! What this binary is: its version and the commit it was built from (A01).

/// The workspace version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The commit the binary was built from (`unknown` when the build had
/// neither `.git` nor `PRX_WAF_GIT_SHA`). See `build.rs`.
pub const GIT_SHA: &str = env!("PRX_WAF_GIT_SHA");

/// `GIT_SHA` when it names a commit.
#[must_use]
pub fn git_sha() -> Option<&'static str> {
    (GIT_SHA != "unknown").then_some(GIT_SHA)
}
