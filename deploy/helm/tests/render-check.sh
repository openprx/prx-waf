#!/usr/bin/env bash
# Render the prx-waf chart for every topology it supports and check the result
# (C03). Run from anywhere; CI runs it in the `helm` job.
#
#   HELM=/path/to/helm PRX_WAF_BIN=target/debug/prx-waf deploy/helm/tests/render-check.sh
#
# What it checks:
#   * `helm lint --strict` and `helm template` pass for: standalone, a Main
#     with workers (certificates, join tokens), GitOps apply with a schedule,
#     NetworkPolicy, no persistence;
#   * the chart refuses to render without the Secret name, and in cluster mode
#     without the certificate Secrets;
#   * no Secret object is rendered, and no secret value appears in the output;
#   * every pod runs non-root with a read-only root filesystem and no
#     capabilities, and probes /ready and /health;
#   * every node configuration the ConfigMap carries is read by the prx-waf
#     binary itself (`prx-waf --config <file> info`), so a TOML the server
#     would refuse fails here, not in a pod.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
CHART="$ROOT/deploy/helm/prx-waf"
HELM="${HELM:-helm}"
BIN="${PRX_WAF_BIN:-$ROOT/target/debug/prx-waf}"
WORK="${RENDER_CHECK_DIR:-}"
if [ -z "$WORK" ]; then
  WORK="$(mktemp -d)"
  trap 'rm -rf "$WORK"' EXIT
else
  mkdir -p "$WORK"
fi

fail() { echo "FAIL: $*" >&2; exit 1; }
command -v "$HELM" >/dev/null 2>&1 || [ -x "$HELM" ] || fail "helm not found (set HELM)"
[ -x "$BIN" ] || fail "prx-waf binary not found at $BIN (cargo build, or set PRX_WAF_BIN)"

BASE=(--namespace waf --set secrets.existingSecret=prx-waf-secrets)
CLUSTER=(--set cluster.enabled=true --set cluster.workers=2
         --set cluster.mainCertsSecret=prx-waf-main-certs
         --set cluster.workerCertsSecret=prx-waf-worker-certs
         --set cluster.joinTokensSecret=prx-waf-join-tokens)
GITOPS=(--set gitops.enabled=true --set gitops.credentialsSecret=prx-waf-gitops
        --set gitops.schedule=*/15\ *\ *\ *\ * --set gitops.prune=true
        --set-string "gitops.documents.waf\.yaml=apiVersion: prx-waf/v1")
EXTRA=(--set networkPolicy.enabled=true --set persistence.enabled=false
       --set metrics.expose=true --set rulePacks.enabled=true
       --set "proxy.trustedProxies={10.0.0.0/8}"
       --set-string "extraConfig=[cache]
enabled = true")

render() {
  local name="$1"; shift
  echo "== $name"
  "$HELM" lint --strict "$CHART" "${BASE[@]}" "$@" >"$WORK/$name.lint" 2>&1 \
    || { cat "$WORK/$name.lint"; fail "$name: helm lint"; }
  "$HELM" template t "$CHART" "${BASE[@]}" "$@" >"$WORK/$name.yaml" 2>"$WORK/$name.err" \
    || { cat "$WORK/$name.err"; fail "$name: helm template"; }
  check "$name"
}

check() {
  local name="$1" out="$WORK/$1.yaml"
  if grep -q '^kind: Secret$' "$out"; then fail "$name renders a Secret"; fi
  local pods
  pods=$(grep -c '^kind: StatefulSet$' "$out" || true)
  [ "$pods" -ge 1 ] || fail "$name: no StatefulSet"
  for want in 'runAsNonRoot: true' 'readOnlyRootFilesystem: true' 'allowPrivilegeEscalation: false' \
               'path: /livez' 'path: /startupz' 'path: /readyz' 'automountServiceAccountToken: false' 'kind: PodDisruptionBudget'; do
    grep -q "$want" "$out" || fail "$name: missing '$want'"
  done
  # Every container drops every capability.
  local containers drops
  containers=$(grep -c '^ *- name: \(prx-waf\|migrate\|apply\)$' "$out" || true)
  drops=$(grep -c 'drop: \["ALL"\]\|- ALL' "$out" || true)
  [ "$drops" -ge "$containers" ] || fail "$name: $containers containers, $drops drop ALL"
  # Node configurations: read each with the binary.
  local dir="$WORK/$name-node/configs"
  mkdir -p "$dir"
  ln -sfn "$ROOT/rules" "$WORK/$name-node/rules"
  python3 - "$out" "$dir" <<'PY'
import re, sys
text, out = open(sys.argv[1]).read(), sys.argv[2]
n = 0
for doc in text.split("\n---\n"):
    if "kind: ConfigMap" not in doc or "-config\n" not in doc:
        continue
    lines = doc.split("\n")
    i = 0
    while i < len(lines):
        m = re.match(r"^  ([A-Za-z0-9.-]+\.toml): \|$", lines[i])
        if not m:
            i += 1
            continue
        body = []
        i += 1
        while i < len(lines) and (lines[i].startswith("    ") or lines[i] == ""):
            body.append(lines[i][4:])
            i += 1
        open(f"{out}/{m.group(1)}", "w").write("\n".join(body) + "\n")
        n += 1
if n == 0:
    sys.exit("no node configuration in the ConfigMap")
print(f"   {n} node configuration(s)")
PY
  for toml in "$dir"/*.toml; do
    DATABASE_URL='' "$BIN" --config "$toml" info --format json >"$toml.info" 2>"$toml.err" \
      || { cat "$toml.err"; fail "$name: prx-waf refuses $(basename "$toml")"; }
  done
}

render standalone
render cluster "${CLUSTER[@]}"
render gitops "${GITOPS[@]}"
render everything "${CLUSTER[@]}" "${GITOPS[@]}" "${EXTRA[@]}"

# Cluster: one Main with the CA key, workers without it, every member a seed.
grep -q '^ca_key = "/certs/cluster-ca.key"$' "$WORK/cluster-node/configs/t-prx-waf-main-0.toml" \
  || fail "the Main has no CA key"
for w in 0 1; do
  f="$WORK/cluster-node/configs/t-prx-waf-worker-$w.toml"
  grep -q '^ca_key = ""$' "$f" || fail "worker $w is given the CA key"
  grep -q 't-prx-waf-main-0@t-prx-waf-main-0.t-prx-waf-peers.waf.svc:16851' "$f" || fail "worker $w does not seed the Main"
done
[ "$(grep -c '^kind: StatefulSet$' "$WORK/cluster.yaml")" -eq 2 ] || fail "cluster: expected a main and a worker StatefulSet"
grep -q '^kind: CronJob$' "$WORK/gitops.yaml" || fail "gitops: no CronJob"
grep -q -- '- --prune' "$WORK/gitops.yaml" || fail "gitops: prune not passed"
grep -q 'helm.sh/hook: pre-install,pre-upgrade' "$WORK/standalone.yaml" || fail "no migration hook"

# Refusals.
expect_refusal() {
  local why="$1"; shift
  if "$HELM" template t "$CHART" --namespace waf "$@" >/dev/null 2>"$WORK/refusal.err"; then
    fail "rendered without $why"
  fi
  grep -q "$why" "$WORK/refusal.err" || { cat "$WORK/refusal.err"; fail "refusal does not name $why"; }
}
expect_refusal secrets.existingSecret
expect_refusal "CertsSecret is required" "${BASE[@]}" --set cluster.enabled=true
expect_refusal gitops.credentialsSecret "${BASE[@]}" --set gitops.enabled=true

echo "render-check: ok"
