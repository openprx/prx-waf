# Releasing prx-waf

This is the operator runbook for cutting a prx-waf release. Everything after
`git push --tags` is automated by
[`.github/workflows/release.yml`](../.github/workflows/release.yml); everything
before it is on you.

Releases are cut from `main` only. Day-to-day work, including the version bump
and the CHANGELOG assembly, lands on `next`, the default branch. `main` only
ever moves by fast-forward: to a `next` commit that GitHub CI has passed
(section 4), or, on the hotfix route in section 7, to a `hotfix/<version>`
commit that it has passed.

---

## 1. Pre-flight

Run the full self-check gauntlet on a **clean, fully committed tree** — a dirty
tree invalidates the result, because the pipeline will build the committed
state, not your working copy.

```bash
git switch next && git pull --ff-only
git status --porcelain   # must be empty

# The admin UI is embedded by rust-embed at compile time and web/admin-ui/dist/
# is gitignored, so nothing below compiles until you build the frontend once.
(cd web/admin-ui && npm ci && npm run build)

# CI sets this for every job; it makes rustc warnings fatal in the test and
# build steps, not only in clippy.
export RUSTFLAGS="-D warnings"

scripts/check-conflict-markers.sh
scripts/changelog.py check
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo check --all-features
cargo machete
cargo audit
cargo deny --all-features check
cargo test --workspace --all-features
cargo build --workspace --release
(cd web/admin-ui && npm run typecheck)

# ACME issuance against a Pebble test CA (CI job `acme-e2e`). CI runs it on every
# push, and a Cargo.lock change can break it without touching the ACME code. It
# needs podman (the default) or docker, curl, openssl and cargo, and starts its
# own throwaway Postgres on 127.0.0.1:15942. Linux only: Pebble runs on the host
# network, which on macOS is the container VM's, so on a macOS release host run
# this line in a Linux VM or container. On a Docker-only host:
#   RUNTIME=docker tests/e2e-acme-pebble.sh
tests/e2e-acme-pebble.sh

# DB-gated suites (#[ignore]d, skipped by the cargo test line above). CI runs
# both in its `db-parity` job. The database comes from the loopback-only test
# compose file:
#   docker compose -f docker-compose.test.yml up -d
#   (afterwards: docker compose -f docker-compose.test.yml down -v)
DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
  cargo test -p waf-engine --test content_security_engine_parity -- --ignored
DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf \
  cargo test -p waf-storage -- --ignored --test-threads=1

# Lane 2 corpus gate, both modes, against the recorded baseline. Linux only:
# tests/lane2/send.py binds a per-case 127.x source address, which fails on
# macOS: on a macOS release host, run this line in a Linux VM or container. It
# needs podman or docker (it starts its own throwaway Postgres on
# 127.0.0.1:15477) and python3, and builds the release binary itself unless
# PRXWAF_BIN is set. It exits non-zero when fewer attacks are detected or more
# benign requests are flagged than tests/lane2/baseline.json allows.
MODE=shadow,enforce BASELINE="$PWD/tests/lane2/baseline.json" tests/lane2/run.sh

git status --porcelain   # must still be empty: no gate may have rewritten Cargo.lock
```

Every line above is mandatory, and none may be skipped because it is slow or
because the tool is not installed: install the tool. For 0.3.1, GitHub CI went
red twice after the release commit and needed extra fix commits: `cargo machete`
was a line in this list and was skipped, and the Lane 2 corpus gate was not in
the list at all.

The same workflows run more on GitHub than the block above covers. For each,
this is why it stays there:

| Workflow or job | Local command | Why GitHub only |
| --- | --- | --- |
| `Sec Audit` (`cargo audit`, `cargo deny check`, ignore-expiry review) | `cargo audit`, `cargo deny --all-features check` above | The action pins its own `cargo-deny`, usually newer than a locally installed one, and a green local run can hide a failure there. The header of `.github/workflows/sec-audit.yml` shows how to reproduce with the pinned binary. The ignore-expiry review is a script embedded in that workflow. |
| `crs-regression` | `MODE=log PL=1,2 BASELINE="$PWD/tests/ftw/baseline.json" tests/ftw/run.sh`, then again with `MODE=cloud` | Needs the pinned OWASP CRS corpus and go-ftw (downloaded on first run), four jobs (2 modes x 2 paranoia levels), and is slow. Path-filtered: it runs when detection code, rules or `Cargo.lock` changed. |
| `Fuzz` (regression on pull and push, scheduled soak) | none | Needs a pinned nightly toolchain and `cargo-fuzz`; the soak is a long scheduled run. Path-filtered to `fuzz/**` and the parser code it covers. |

The release commit always changes `Cargo.lock`, which is in the path filters of
`lane2-corpus`, `crs-regression` and `Sec Audit`, so all three always run on
`$REL`, on `next` as well as on `main`. That is why the Lane 2 line is in the
block above even for a release that touches no detection code.

All green, or you do not tag.

---

## 2. Bump the version

The workspace uses a single inherited version. Edit **one** place:

```toml
# Cargo.toml
[workspace.package]
version = "0.2.28"   # <- here
```

Then refresh the lockfile so the workspace members' recorded versions follow:

```bash
cargo update --workspace   # or: cargo check, which rewrites Cargo.lock
git diff Cargo.lock        # expect only the seven workspace crates' versions to move
                           # (prx-waf, gateway, waf-api, waf-cluster, waf-common,
                           # waf-engine, waf-storage)
```

The version is also quoted in the README's install examples and in
`docs/capabilities.json`, the capability manifest the build produces (A01).
Regenerate both, or CI's `Documented numbers` step and the waf-engine test
`capability_manifest` fail:

```bash
PRX_WAF_UPDATE_CAPABILITIES=1 cargo test -p waf-engine --test capability_manifest
scripts/capabilities.py render   # README.md, docker-compose.yml, tests/ftw/README.md
git diff --stat                  # expect docs/capabilities.json and the version examples
```

Versioning rules (pre-1.0, SemVer-flavoured):

| Change                                                              | Bump  |
| ------------------------------------------------------------------- | ----- |
| Bug fix, detection tuning, dependency bump                          | patch |
| New feature, new rule set, new config key with a safe default       | minor |
| Security fix that needs a new key with a safe default or a new refusal | patch — listed under Behaviour changes in the CHANGELOG |
| Config key removed/renamed, startup now refuses a previously valid config, admin API breaking change | minor (pre-1.0) — and say so loudly in the CHANGELOG |

The release pipeline **fails the build** if the tag does not match
`[workspace.package] version`. That check exists so a published
`prx-waf-0.2.28-*.tar.gz` can never contain a binary that reports `0.2.27`.

---

## 3. Assemble the CHANGELOG entry

`CHANGELOG.md` follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
The release job extracts the section whose heading starts with
`## [<version>]` and uses it verbatim as the release body, so the heading must
match the tag exactly.

You do not write that section by hand. Entries arrive during the cycle as one
file per change in `changelog.d/` (see [CONTRIBUTING.md](../CONTRIBUTING.md));
this step turns them into the version section and deletes them.

```bash
scripts/changelog.py render          # read it first — this is the release body
scripts/changelog.py release 0.2.28  # splice it in, delete and stage fragments
```

`release` refuses to run if any fragment is malformed, if the version already
has a section, or if `changelog.d/` is empty. All three fail here, on your
terminal, before a tag exists. Nothing in `.github/workflows/release.yml`
assembles anything — a release that has begun publishing must not be able to
discover that its notes will not build.

Then read the result and edit `CHANGELOG.md` directly if the assembled section
needs a lead paragraph or reordering within a subsection. What the script gives
you is the raw material, not the finished page. Check that:

- `### Behaviour changes` comes first when the release has any (a patch
  release under the security row of the versioning table always has), then
  `### Security`, which names the advisory or CVE ID and the reporter's
  credit. This is the section operators grep for when deciding whether to
  page someone. Order is by category, so this holds automatically as long as
  the fragments were filed under `security-*`.
- Every `### Breaking Changes` bullet states what an operator has to *do*, not
  just what changed. "Startup now refuses X — set `y.z = true` to keep the old
  behaviour" is useful; "hardened X" is not.

If no matching section exists the pipeline emits a warning and falls back to
GitHub's auto-generated commit notes. That is a degraded release — fix the
CHANGELOG instead of shipping it.

Commit the bump:

```bash
git add Cargo.toml Cargo.lock CHANGELOG.md changelog.d
git commit -m "chore: release 0.2.28"
git push origin next
```

If the push is rejected, something reached `next` while you worked. Do not
rebase the release commit onto it: that change would ship in 0.2.28 while its
changelog fragment waited for the next release. Drop the commit and start
again from section 1:

```bash
git fetch origin && git reset --hard origin/next
```

Once the push succeeds, pin the commit you pushed. Every later step checks,
promotes and tags this SHA, never a branch name, because `next` keeps moving
as other work lands:

```bash
REL=$(git rev-parse HEAD)
echo "$REL"
# In a new shell before promotion, recover it with:
# REL=$(git log -1 --format=%H --grep='^chore: release 0.2.28$' origin/next)
```

Wait for GitHub to finish every run on `$REL` itself; a green run on a later
`next` commit says nothing about this one:

```bash
gh run list --commit "$REL" --branch next --event push \
  --json workflowName,status,conclusion
```

`CI` must be in the list, and every run in it must be `completed` with
conclusion `success` (`Scorecard` aside: it scores, it does not gate). Wait
out anything queued or in progress; re-run anything cancelled. Anything else
means you do not promote: revert the release commit on `next`, which puts the
fragments and the old version back, land the fix there, and start again from
section 1.

`git revert "$REL"` is right only while `$REL` is the `chore: release X.Y.Z`
commit itself. When fix commits were added on top and `REL` was moved to the
newest one (section 7), revert the release commit, not `$REL`:

```bash
git revert "$(git log -1 --format=%H --grep='^chore: release 0.2.28$' origin/next)"
```

The revert can conflict in `Cargo.lock` when later commits changed it. Keep
`next`'s dependency state and let cargo rewrite the seven workspace versions
(`prx-waf`, `gateway`, `waf-api`, `waf-cluster`, `waf-common`, `waf-engine`,
`waf-storage`) from the reverted `Cargo.toml`:

```bash
git checkout --ours Cargo.lock        # during a revert, "ours" is next's side
cargo update --workspace              # or a plain cargo check
git diff HEAD -- Cargo.lock           # must show only the seven version lines going back
git add Cargo.lock && git revert --continue
```

---

## 4. Promote, tag and push

Fast-forward `main` to the pinned commit:

```bash
git switch main && git pull --ff-only
git merge --ff-only "$REL"
git push origin main
```

`--ff-only` makes `main` land on exactly `$REL`, not on a merge of it. If it
refuses, `main` has diverged from `next`: do not force it, find out why first.
From here on `main`'s tip is `$REL` by construction, so a new shell recovers
it with `git fetch origin && REL=$(git rev-parse origin/main)`.

The push runs CI on `$REL` again, on `main`; wait for that too before tagging:

```bash
gh run list --commit "$REL" --branch main --event push \
  --json workflowName,status,conclusion
```

The criterion is the one from section 3: `CI` is in the list, and every run
is `completed` with conclusion `success`, `Scorecard` aside. These runs can
fail where the ones on `next` passed: an advisory published in between fails
`Sec Audit`, and the push to `main` diffs the whole release range, so a
path-filtered workflow can run here that did not run for `$REL` on `next`.
If one fails, do not tag. `main` is still an ancestor of `next`, so fix it as
in the first case of section 7: the fix lands on `next`, is pinned as the new
`REL`, and `main` is fast-forwarded to it again.

The tag must be `v` + the exact workspace version, matching `v*.*.*`. Tag
`$REL`, which is now `main`'s tip — never a commit that only `next` has.

```bash
git tag -a v0.2.28 -m "prx-waf 0.2.28" "$REL"
git push origin v0.2.28
```

A pre-release suffix (`v0.2.28-rc.1`) is detected automatically and the GitHub
Release is marked as a pre-release.

---

## 5. What the pipeline does

`.github/workflows/release.yml`, triggered by the tag push:

| Job        | What it does                                                                                                                                                       |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `frontend` | `npm ci && npm run build` in `web/admin-ui/`, uploads `dist/` as an artifact. Built **once** so every published binary embeds a byte-identical admin UI.             |
| `gate`     | Verifies tag == workspace version, then `cargo fmt --check`, `clippy` (`-D warnings`), `cargo test --workspace --all-features`. Nothing is published if this fails.  |
| `build`    | Matrix over `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`. Downloads the UI artifact, `cargo build --release --locked -p prx-waf`, strips, tars.        |
| `publish`  | SBOM, checksums, cosign signatures, SLSA provenance, GitHub Release.                                                                                                 |
| `publish-image` | Unpacks the same tarballs into a multi-arch image, pushes it to `ghcr.io/openprx/prx-waf`, signs and attests it.                                               |

Published assets, per release:

```
prx-waf-<version>-x86_64-unknown-linux-gnu.tar.gz        (+ .sig, .pem)
prx-waf-<version>-aarch64-unknown-linux-gnu.tar.gz       (+ .sig, .pem)
prx-waf-<version>-sbom.cdx.json                          (+ .sig, .pem)
SHA256SUMS                                               (+ .sig, .pem)

ghcr.io/openprx/prx-waf:v<version>                       (linux/amd64 + linux/arm64)
ghcr.io/openprx/prx-waf:latest                           (stable releases only)
```

Each tarball unpacks to `prx-waf-<version>-<target>/` containing the stripped
binary plus `configs/`, `rules/`, `migrations/`, `README.md`, `CHANGELOG.md`,
`LICENSE-APACHE`, `LICENSE-MIT`, `SECURITY.md`.

Signing is **cosign keyless**: the pipeline gets a short-lived certificate from
Fulcio bound to the workflow's GitHub OIDC identity and logs the signature to
the Rekor transparency log. There is no long-lived private key in the project,
nothing to rotate, and nothing to steal. Build provenance is a SLSA attestation
stored by GitHub, verifiable with `gh attestation verify`.

Typical wall-clock: 15–35 minutes, dominated by the `gate` job.

### The container image

`publish-image` does not compile anything. It downloads the `build` job's
tarballs, unpacks `prx-waf` out of each into `dist/linux/amd64/` and
`dist/linux/arm64/`, checks each one's ELF architecture, and feeds them to
`Dockerfile.release` through buildx's `TARGETARCH`. The bytes in the image are
therefore the bytes in the tarball the release signed — a `cargo build` inside
the image would ship users a binary that no signature or provenance statement
on the release page covers, and would add two full compiles to the release.

Tags are `v<version>` always, and `latest` only when the tag has no `-` in it.
The tag pattern is `v*.*.*`, so a `-` can only come from a pre-release suffix;
`v0.2.61-rc.1` publishes `:v0.2.61-rc.1` and moves nothing else. That is the
same test the Release job uses to set `prerelease`, and it lives in the
workflow so that it holds whether or not anyone remembers it.

The image is signed by digest with cosign keyless, gets the release's CycloneDX
SBOM attached as a cosign attestation, and gets a SLSA provenance attestation
pushed to the registry as an OCI referrer. The job's only credential is the
run-scoped `GITHUB_TOKEN`; there is still no repository secret anywhere in this
pipeline.

The image declares no `HEALTHCHECK`, and that is deliberate. `HEALTHCHECK` is a
Docker extension: the OCI image configuration reserves the `Healthcheck` key
without defining it, buildkit exports OCI media types for every image result,
and the field is dropped on the way out. `v0.2.119` was published from a
`Dockerfile.release` that declared one, and the config under its
`application/vnd.oci.image.index.v1+json` has no healthcheck anywhere in it.
The only way to keep the instruction is `oci-mediatypes=false`, which buildkit
refuses for an annotated image — `cannot export annotations with
"oci-mediatypes=false"` — so keeping it would cost the annotated OCI index the
release's supply-chain metadata rides on, in exchange for a field Kubernetes
ignores in favour of its own probes. Health checking is therefore the
orchestrator's job: `docker-compose.yml` and `docker-compose.firedrill.yml`
each define one against `/health`, and a bare `docker run` that wants the same
behaviour passes `--health-cmd 'curl -fsS http://localhost:9527/health'`.

Emulation note: QEMU is set up because the image's `apt-get` layer runs
target-architecture code. Nothing else in the build does — the binary is copied
in, never executed — so arm64 costs one short emulated layer, not a compile.

---

## 6. Verify the published release

Do this yourself before announcing, exactly as a user would. Download the
assets from the release page:

```bash
VERSION=0.2.28
TARGET=x86_64-unknown-linux-gnu
BASE="https://github.com/openprx/prx-waf/releases/download/v${VERSION}"

curl -fLO "${BASE}/prx-waf-${VERSION}-${TARGET}.tar.gz"
curl -fLO "${BASE}/prx-waf-${VERSION}-${TARGET}.tar.gz.sig"
curl -fLO "${BASE}/prx-waf-${VERSION}-${TARGET}.tar.gz.pem"
curl -fLO "${BASE}/SHA256SUMS"
curl -fLO "${BASE}/SHA256SUMS.sig"
curl -fLO "${BASE}/SHA256SUMS.pem"
```

**a. Checksums**

```bash
sha256sum --check --ignore-missing SHA256SUMS
```

**b. Signature (cosign keyless).** The identity check is the part that matters
— a signature alone only proves *someone* signed it. Pinning
`--certificate-identity-regexp` to this repository's release workflow and
`--certificate-oidc-issuer` to GitHub's OIDC issuer is what proves *our*
pipeline produced it.

```bash
cosign verify-blob \
  --certificate "prx-waf-${VERSION}-${TARGET}.tar.gz.pem" \
  --signature   "prx-waf-${VERSION}-${TARGET}.tar.gz.sig" \
  --certificate-identity-regexp '^https://github\.com/openprx/prx-waf/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  "prx-waf-${VERSION}-${TARGET}.tar.gz"
```

Expected output: `Verified OK`. Anything else — treat the artifact as
untrusted and tell us via [SECURITY.md](../SECURITY.md).

The same command works for `SHA256SUMS` and the SBOM; swap the three filenames.

**c. Build provenance (SLSA)**

```bash
gh attestation verify "prx-waf-${VERSION}-${TARGET}.tar.gz" --repo openprx/prx-waf
```

This proves which workflow, which commit, and which runner produced the file.

**d. Smoke test the binary and the embedded UI**

The shipped `configs/default.toml` cannot start as it is. Its `database_url`
names the host `postgres`, which exists only inside compose, and startup runs the
migrations, so a reachable PostgreSQL is required. `JWT_SECRET` is mandatory
(unset, shorter than 32 characters, fewer than 8 distinct characters, or a known
placeholder: the server refuses to start). `MASTER_KEY` (at least 32 characters,
placeholders refused) is read only when a secret is written or a stored
notification secret is decrypted, such as a CrowdSec key or a notification
channel, but set it anyway. `ADMIN_PASSWORD` is optional: if unset, a random
admin password is generated and printed once to stdout. The proxy listens on
port 80, which needs root on Linux, and no environment variable moves the proxy
or API listen address (`DATABASE_URL` does override `storage.database_url`), so
the run below uses a temporary copy of the config: proxy and management API on
loopback high ports, TLS listener off. Run it as a normal user on a Linux host,
from the directory the tarball was downloaded to. `REPO` must be an **absolute**
path to your `prx-waf` checkout, which supplies `docker-compose.test.yml`.

Everything after `--version` runs in a subshell, so the secrets never reach your
own shell, and the trap stops the server, runs `down -v` and removes the temp
directory whether the checks pass, fail or you press Ctrl-C. Every check prints
`PASS` or `FAIL`; the last line is `SMOKE PASS` only if all of them passed.

```bash
REPO=/absolute/path/to/your/prx-waf-checkout
tar -xzf "prx-waf-${VERSION}-${TARGET}.tar.gz"
cd "prx-waf-${VERSION}-${TARGET}"
./prx-waf --version          # must print ${VERSION}

(
  set -euo pipefail
  COMPOSE=(docker compose -f "$REPO/docker-compose.test.yml")   # podman compose also works
  SMOKE_DIR="$(mktemp -d)"
  WAF_PID=""
  cleanup() {
    status=$?
    trap '' INT TERM   # a second Ctrl-C must not abort the teardown
    trap - EXIT
    set +e
    if [ -n "$WAF_PID" ] && kill -0 "$WAF_PID" 2>/dev/null; then
      # A background job of a subshell starts with SIGINT ignored, and prx-waf
      # installs no handler until startup (database connect, migrations) is
      # done, so the signal can be discarded: poll, then SIGKILL.
      kill -INT "$WAF_PID" 2>/dev/null
      for _ in $(seq 1 20); do
        kill -0 "$WAF_PID" 2>/dev/null || break
        sleep 0.5
      done
      kill -KILL "$WAF_PID" 2>/dev/null
      wait "$WAF_PID" 2>/dev/null
    fi
    "${COMPOSE[@]}" down -v >/dev/null 2>&1 || echo "WARNING: down -v failed; remove the prx-waf-test containers and volume by hand"
    rm -rf "$SMOKE_DIR"
    if [ "$status" -eq 0 ]; then echo "SMOKE PASS"; else echo "SMOKE FAIL"; fi
    exit "$status"
  }
  trap cleanup EXIT
  trap 'exit 130' INT TERM
  fail() { echo "FAIL: $1"; tail -n 50 "$SMOKE_DIR/run.log" 2>/dev/null || true; exit 1; }

  # Throwaway database on 127.0.0.1:15432 (user, password, database: prx_waf).
  "${COMPOSE[@]}" up -d
  ready=0
  for _ in $(seq 1 60); do
    if "${COMPOSE[@]}" exec -T postgres pg_isready -U prx_waf -d prx_waf >/dev/null 2>&1; then
      ready=1; break
    fi
    sleep 1
  done
  [ "$ready" = 1 ] || { echo "FAIL: database"; exit 1; }
  echo "PASS: database"

  # Secrets live in shell variables of this subshell only: never in a file,
  # never echoed.
  export JWT_SECRET="$(openssl rand -hex 32)"
  export MASTER_KEY="$(openssl rand -hex 32)"
  export ADMIN_PASSWORD="$(openssl rand -hex 16)"
  export DATABASE_URL=postgresql://prx_waf:prx_waf@127.0.0.1:15432/prx_waf

  # Temporary config copy: proxy on 127.0.0.1:8080, management API on
  # 127.0.0.1:19527 (so it neither listens on every interface nor collides with
  # another prx-waf on 9527), TLS listener off (it would otherwise bind
  # 0.0.0.0:443 as soon as the database holds a certificate).
  sed -e 's|^listen_addr = "0.0.0.0:80"$|listen_addr = "127.0.0.1:8080"|' \
      -e 's|^listen_addr = "0.0.0.0:9527"$|listen_addr = "127.0.0.1:19527"|' \
      -e 's|^listen_addr_tls = "0.0.0.0:443"$|listen_addr_tls = ""|' \
      configs/default.toml > "$SMOKE_DIR/config.toml"
  for want in 'listen_addr = "127.0.0.1:8080"' 'listen_addr = "127.0.0.1:19527"' 'listen_addr_tls = ""'; do
    grep -qxF "$want" "$SMOKE_DIR/config.toml" || fail "config rewrite: $want"
  done
  echo "PASS: config"

  ./prx-waf --config "$SMOKE_DIR/config.toml" run >"$SMOKE_DIR/run.log" 2>&1 &
  WAF_PID=$!

  # Migrations plus start took about 55 s on a slow host: allow 180 s, and stop
  # waiting the moment the process has exited.
  echo "waiting for /health (up to 180 s)"
  up=0
  for _ in $(seq 1 180); do
    kill -0 "$WAF_PID" 2>/dev/null || break
    if curl -fsS http://127.0.0.1:19527/health >"$SMOKE_DIR/health.json" 2>/dev/null; then
      up=1; break
    fi
    sleep 1
  done
  [ "$up" = 1 ] || fail "/health did not answer (process exited or 180 s passed)"
  echo "PASS: /health 200"
  grep -qF "\"version\":\"${VERSION}\"" "$SMOKE_DIR/health.json" \
    || fail "/health version is not ${VERSION}: $(cat "$SMOKE_DIR/health.json")"
  echo "PASS: /health version ${VERSION}"

  curl -fsS http://127.0.0.1:19527/ui/ >"$SMOKE_DIR/ui.html" || fail "/ui/ request"
  grep -qi '<!doctype html' "$SMOKE_DIR/ui.html" || fail "/ui/ is not HTML"
  echo "PASS: /ui/ is HTML"
  head -c 200 "$SMOKE_DIR/ui.html"; echo
)
```

Step (d) is not optional. The embedded admin UI is the one thing that can be
silently empty in a release — if `frontend` produced a stale or partial `dist/`,
everything else still passes.

**e. arm64** — if you have no arm64 host, at minimum:

```bash
file prx-waf-${VERSION}-aarch64-unknown-linux-gnu/prx-waf   # ELF 64-bit ARM aarch64
```

**f. Container image.** Verify by digest, not by tag — `latest` will point
somewhere else one release from now, and the digest is the only thing a
signature can be pinned to.

```bash
docker pull "ghcr.io/openprx/prx-waf:v${VERSION}"

# cosign v2.x as shown. On cosign v3 add --new-bundle-format=false (see below).
cosign verify "ghcr.io/openprx/prx-waf:v${VERSION}" \
  --certificate-identity-regexp '^https://github\.com/openprx/prx-waf/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'

# SBOM attestation (CycloneDX predicate, same document as the release asset)
cosign verify-attestation --type cyclonedx "ghcr.io/openprx/prx-waf:v${VERSION}" \
  --certificate-identity-regexp '^https://github\.com/openprx/prx-waf/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'

# Build provenance
gh attestation verify "oci://ghcr.io/openprx/prx-waf:v${VERSION}" --repo openprx/prx-waf

# Both architectures present in one manifest list
docker buildx imagetools inspect "ghcr.io/openprx/prx-waf:v${VERSION}"

# And it runs. `latest` must not have moved for a pre-release.
docker run --rm "ghcr.io/openprx/prx-waf:v${VERSION}" /usr/local/bin/prx-waf --version
docker buildx imagetools inspect ghcr.io/openprx/prx-waf:latest --format '{{.Manifest.Digest}}'
```

**cosign version.** The release images are signed with cosign v2.x
(`sigstore/cosign-installer@v3` is a floating tag; it installed v2.5.2 for
0.3.1), which writes the legacy
`.sig` / `.att` tag layout. With cosign v2.x the two commands above need no
extra flag. With cosign v3, both fail by default (`no matching signatures
exist`, and `none of the attestations matched the predicate type: cyclonedx`)
even though nothing is wrong with the image. Add `--new-bundle-format=false` to
each; cosign v3 prints a deprecation notice for the flag, which is expected:

```bash
cosign verify "ghcr.io/openprx/prx-waf:v${VERSION}" --new-bundle-format=false \
  --certificate-identity-regexp '^https://github\.com/openprx/prx-waf/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'

cosign verify-attestation --type cyclonedx --new-bundle-format=false \
  "ghcr.io/openprx/prx-waf:v${VERSION}" \
  --certificate-identity-regexp '^https://github\.com/openprx/prx-waf/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'
```

The release-asset check in step b (`cosign verify-blob`) works on both majors as
documented; cosign v3 prints a deprecation warning for `--certificate`, which is
expected. `gh attestation verify` does not use cosign.

If the image smoke test above goes beyond `--version` (it starts the server), it
needs the same database and secrets as step d.

The manifest must be an image *index* with both platforms under it, and the
config must contain no healthcheck — see [the container image](#the-container-image)
for why the second one is expected rather than a defect.

---

## 7. When something goes wrong

**The pipeline failed before the Release was created.** Nothing was published.
Delete the tag, land the fix on `next`, and treat the fix commit as the
release commit: pin it as `REL` once it is pushed and wait for its runs
(section 3), fast-forward `main` to it and wait again (section 4), then tag it.
Pin it with `REL=$(git rev-parse HEAD)` straight after the push. Section 3's
`--grep` recovery would find the old release commit instead, so a new shell
takes the fix's SHA from `git log origin/next` until `main` has been
fast-forwarded to it, and from `origin/main` after that.
If anything besides the fix has reached `next` since the release commit, it
would ship under notes that do not mention it. Take the hotfix route below
instead, keeping the version: cherry-pick the fix, skip the bump and the
assembly, and pin the cherry-picked commit as `REL`.

```bash
git tag -d v0.2.28
git push origin :refs/tags/v0.2.28
# ... fix pushed to next and pinned as REL, its runs green, main
#     fast-forwarded to REL, the runs on main green ...
git tag -a v0.2.28 -m "prx-waf 0.2.28" "$REL" && git push origin v0.2.28
```

Re-using a tag is only acceptable while **no release assets have been
published**. Once artifacts exist, someone may have downloaded them, and a
mutated tag makes every recorded signature and provenance statement a lie.

**A bad release is already published.** Do not delete it and do not re-use the
version. Roll forward:

1. Immediately mark the release as a pre-release, or edit the body to start
   with a bold "**DO NOT USE — see v0.2.29**" line. Leave the assets in place;
   deleting them breaks checksum verification for people who already have them
   and destroys the transparency-log trail.
2. Fix the defect on `next`, with a `changelog.d/` fragment that names the
   broken version explicitly.
3. Cut the next patch version through sections 1-4 and verify it per section
   6. If `next` holds unreleased work that must not ship, cut it through the
   hotfix route below instead.
4. If the defect is a security regression, open a GitHub Security Advisory as
   well — see [SECURITY.md](../SECURITY.md).

**`next` holds unreleased work that must not ship.** This is the one exception
to promoting `next`. Land the fix on `next` as usual, with its `changelog.d/`
fragment, then cut `hotfix/<version>` from `main` and cherry-pick the fix:

```bash
git switch main && git pull --ff-only
git switch -c hotfix/0.2.29
git cherry-pick -x <fix-commit-on-next>
```

Run sections 1-3 on this branch, section 1 included: the pre-flight checks
(all of that block except its first line, which would switch to `next`), the
version bump, and the CHANGELOG assembly, which consumes the fix's fragment.
Commit as in section 3, but push the hotfix branch and pin its tip:

```bash
git add Cargo.toml Cargo.lock CHANGELOG.md changelog.d
git commit -m "chore: release 0.2.29"
git push origin hotfix/0.2.29
REL=$(git rev-parse HEAD)
# In a new shell before promotion, recover it with:
# REL=$(git rev-parse origin/hotfix/0.2.29)
```

Every workflow that gates `next` also runs on `hotfix/**` pushes. Wait for the
runs on `$REL` exactly as in section 3, with `--branch hotfix/0.2.29`. If one
fails, do not promote: commit the fix on the hotfix branch, push it, and pin
the new tip as `REL`. Then fast-forward `main` to it, wait for the runs on
`main`, and tag it, as in section 4:

```bash
git switch main && git pull --ff-only
git merge --ff-only "$REL"
git push origin main
# ... the runs on main green (section 4) ...
git tag -a v0.2.29 -m "prx-waf 0.2.29" "$REL" && git push origin v0.2.29
```

Finally merge `main` back into `next`, so `next` contains the release commit
and later promotions are fast-forwards again. A plain merge is not enough. On
`main`, the cherry-pick added the fix's fragment and the release commit
deleted it, so `main` shows no change to that file since the hotfix was cut,
while `next` still holds the copy that came with the original fix. The merge
keeps that copy, and the next release would publish the entry a second time.
Inside the merge commit, delete every fragment that a commit on `main` but not
on `next` deleted. Outside this route `main` only fast-forwards to `next`
commits, so those are exactly the hotfix branch's commits: the cherry-picks,
the release commit, and any fix that followed it:

```bash
git switch next && git pull --ff-only
git merge --no-ff --no-commit main
# Resolve any conflicts first. Then drop every fragment the hotfix deleted:
git log --no-renames --format= --name-only --diff-filter=D HEAD..MERGE_HEAD \
  -- changelog.d/ | sort -u | xargs -r git rm --quiet --ignore-unmatch --
scripts/changelog.py check
scripts/changelog.py render  # must repeat nothing from the [0.2.29] section
git commit -m "Merge main into next after the 0.2.29 hotfix" \
  -m "Drop the changelog fragments the 0.2.29 release already consumed."
git push origin next
git push origin --delete hotfix/0.2.29 && git branch -d hotfix/0.2.29
```

`render` reports an error and no section when the hotfix consumed the only
fragment `next` had; that is the expected result, not a failure. The list
comes from the merge in progress (`HEAD..MERGE_HEAD` is what `main` has and
`next` lacks), so this step needs no `REL` and works from a new shell.

**The Release exists but assets are missing or unsigned.** Re-running the
`publish` job alone is safe only if the `build` artifacts are still retained (7
days). Otherwise re-run the whole workflow from the tag
(`gh run rerun <run-id> --failed`). If the workflow was already re-run and the
Release now has duplicate assets, delete the *duplicates* only, never the
originals.

**The Release exists but the image does not.** `publish-image` runs after the
Release is created, and the release notes name the image unconditionally, so a
failure here leaves notes pointing at a `docker pull` that 404s. Re-run the
`publish-image` job alone — it is idempotent and depends only on artifacts that
are retained for 7 days. If the artifacts have expired, re-run the workflow
from the tag; the image content is a function of the tag, not of when it is
built. Never fix this by hand-pushing an image built on a workstation: it would
carry no provenance and no signature that `cosign verify` would accept.

**A published image is bad but its tarball is fine.** The image tag is
immutable by convention, not by GHCR policy — do not overwrite it. Roll forward
exactly as for a bad release, and if the bad image is `latest`, cutting the next
patch release is what moves `latest` off it.

**Operator downgrade path.** Every release tarball is self-contained, so
rolling a deployment back is: stop the service, unpack the previous version,
restore the previous `configs/`, start. Check the previous release's
`### Breaking Changes` section first — if it introduced a database migration,
downgrading may require restoring a DB snapshot taken before the upgrade. Take
that snapshot before every upgrade.

A rollback that has to be done without dropping connections uses the same
handover as an upgrade — see [graceful-upgrade.md](graceful-upgrade.md) — with
the old binary as the incoming process. It only works when the version being
rolled back to can read the current database schema, which is the same
constraint as above.

---

## 8. Post-release

- Confirm the latest OpenSSF Scorecard run did not regress. Scorecard scores
  the default branch, `next`, and nothing else; `main` is never scored.
- Confirm the pinned versions in the README and `docker-compose.yml` comments
  still name a version that exists.
- On the **first** release after this pipeline changed: check that the GHCR
  package exists and is public (a package created by a workflow push is private
  until an owner flips it), and that `docker pull` works from a logged-out
  client. Nothing in the workflow can assert that for you. Done once, against
  `v0.2.119`: the package is public, an anonymous pull succeeds, the manifest is
  a real `application/vnd.oci.image.index.v1+json` carrying `linux/amd64` and
  `linux/arm64`, and `CMD` survives intact. Two things nobody has checked yet:
  that the arm64 image runs on arm64 hardware, and that `latest` is withheld
  from a `-rc` tag — no pre-release has ever been cut.
- Close the milestone and thank external reporters credited in the CHANGELOG.
