//! Records build provenance at compile time:
//! - `PRX_WAF_GIT_SHA`: commit SHA (env override or `git rev-parse HEAD`)
//! - `PRX_WAF_BUILD_CHANNEL`: `release` when an exact `v*` tag matches HEAD
//!   (or `PRX_WAF_BUILD_CHANNEL` env override), otherwise `next`
//! - `PRX_WAF_GIT_DIRTY`: `true` when tracked working-tree changes exist
//! - `PRX_WAF_UI_DIGEST`: SHA-256 hex of embedded Admin UI `dist/` assets (or
//!   `unbuilt` when no built assets are present)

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

fn compute_ui_digest(dist_dir: &Path) -> String {
    let index = dist_dir.join("index.html");
    if !index.is_file() {
        return "unbuilt".to_owned();
    }
    println!("cargo:rerun-if-changed={}", index.display());
    // Lightweight deterministic FNV-1a 128-bit fingerprint over sorted files in dist/
    // (avoids adding build-dependencies while changing whenever any asset changes).
    let mut files = Vec::new();
    collect_files(dist_dir, &mut files);
    files.sort();
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
    for path in files {
        if path.file_name().and_then(|n| n.to_str()) == Some(".gitkeep") {
            continue;
        }
        if let Ok(rel) = path.strip_prefix(dist_dir) {
            for b in rel.to_string_lossy().as_bytes() {
                h1 = (h1 ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3);
                h2 = (h2 ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3);
            }
        }
        if let Ok(bytes) = std::fs::read(&path) {
            for b in &bytes {
                h1 = (h1 ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3);
            }
            h2 = (h2 ^ (bytes.len() as u64)).wrapping_mul(0x0100_0000_01b3);
        }
    }
    format!("{h1:016x}{h2:016x}")
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=PRX_WAF_GIT_SHA");
    println!("cargo:rerun-if-env-changed=PRX_WAF_BUILD_CHANNEL");
    println!("cargo:rerun-if-env-changed=PRX_WAF_GIT_DIRTY");
    println!("cargo:rerun-if-env-changed=PRX_WAF_UI_DIGEST");

    let sha = match std::env::var("PRX_WAF_GIT_SHA") {
        Ok(value) if !value.trim().is_empty() => value.trim().to_owned(),
        _ => {
            watch_git_state();
            git(&["rev-parse", "HEAD"]).unwrap_or_else(|| "unknown".to_owned())
        }
    };

    let channel = match std::env::var("PRX_WAF_BUILD_CHANNEL") {
        Ok(value) if !value.trim().is_empty() => value.trim().to_owned(),
        _ => {
            let exact_tag = git(&["describe", "--tags", "--exact-match", "--match", "v*"]);
            if exact_tag.is_some() {
                "release".to_owned()
            } else {
                "next".to_owned()
            }
        }
    };

    let dirty = match std::env::var("PRX_WAF_GIT_DIRTY") {
        Ok(value) if !value.trim().is_empty() => value.trim().to_owned(),
        _ => {
            let status = git(&["status", "--porcelain", "--untracked-files=no"]);
            if status.is_some() { "true" } else { "false" }.to_owned()
        }
    };

    let ui_digest = match std::env::var("PRX_WAF_UI_DIGEST") {
        Ok(value) if !value.trim().is_empty() => value.trim().to_owned(),
        _ => {
            let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
            let dist = manifest_dir.join("../../web/admin-ui/dist");
            compute_ui_digest(&dist)
        }
    };

    println!("cargo:rustc-env=PRX_WAF_GIT_SHA={sha}");
    println!("cargo:rustc-env=PRX_WAF_BUILD_CHANNEL={channel}");
    println!("cargo:rustc-env=PRX_WAF_GIT_DIRTY={dirty}");
    println!("cargo:rustc-env=PRX_WAF_UI_DIGEST={ui_digest}");
}
