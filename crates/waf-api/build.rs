//! Records the commit the binary is built from as `PRX_WAF_GIT_SHA` (A01).
//!
//! `PRX_WAF_GIT_SHA` in the build environment wins (a container build has no
//! `.git`); otherwise `git rev-parse HEAD` in the source tree; otherwise
//! `unknown`. The script reruns when HEAD or the branch it names moves, so the
//! recorded commit follows the tree without rebuilding anything else.

use std::path::{Path, PathBuf};
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

fn watch_git_state() {
    let Some(git_dir) = git(&["rev-parse", "--git-dir"]).map(PathBuf::from) else {
        return;
    };
    let common = git(&["rev-parse", "--git-common-dir"]).map_or_else(|| git_dir.clone(), PathBuf::from);
    let head = git_dir.join("HEAD");
    println!("cargo:rerun-if-changed={}", head.display());
    println!("cargo:rerun-if-changed={}", common.join("packed-refs").display());
    if let Ok(contents) = std::fs::read_to_string(&head)
        && let Some(reference) = contents.trim().strip_prefix("ref: ")
    {
        println!("cargo:rerun-if-changed={}", common.join(Path::new(reference)).display());
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=PRX_WAF_GIT_SHA");
    let sha = match std::env::var("PRX_WAF_GIT_SHA") {
        Ok(value) if !value.trim().is_empty() => value.trim().to_owned(),
        _ => {
            watch_git_state();
            git(&["rev-parse", "HEAD"]).unwrap_or_else(|| "unknown".to_owned())
        }
    };
    println!("cargo:rustc-env=PRX_WAF_GIT_SHA={sha}");
}
