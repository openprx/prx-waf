#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# prx-waf disaster-recovery drills (C05): measure RTO and RPO.
#
#   tests/dr/drill.sh restore     # a stack of its own: back up, lose the
#                                 # database, restore into a fresh one
#   tests/dr/drill.sh failover    # a running Compose cluster: kill the Main
#
# The model the numbers belong to is docs/disaster-recovery.md. Every run
# writes $OUT/<drill>.json and $OUT/<drill>.md and prints the result.
#
# restore: needs podman or docker, curl, python3 and a prx-waf binary
#   (PRXWAF_BIN, default target/release/prx-waf, built when missing). Starts a
#   PostgreSQL container and prx-waf on ports of its own, creates a site
#   through the admin API, takes an online backup, creates a second site (the
#   change the backup does not hold), then destroys the database container
#   and the process (SIGKILL), starts an empty database, restores, starts
#   prx-waf and waits for /ready and for the first site to proxy again.
#     RTO = disaster -> proxying again, split into database, restore, start;
#     RPO = disaster - the backup's snapshot instant; the second site must
#           be gone (lost) and the first one back.
#   Everything it starts is removed on exit.
#
# failover: needs the cluster of docker-compose.cluster.yml running and joined
#   (docs/cluster-guide.md) and ADMIN_PASSWORD; PROBE_HOST names a site the
#   workers proxy (default: none, so a probe shows the proxy answers). It never starts, stops or
#   removes anything but cluster-node-a, which it kills (SIGKILL) and starts
#   again. While the Main is gone it probes every second: each worker's
#   /ready and its proxy (through `exec curl` inside the worker), and every
#   node's cluster role.
#     data-plane RTO   = longest run of failed proxy probes on any worker;
#     control-plane RTO = kill -> a worker reports itself Main (election);
#     recovery          = restart -> node-a ready and Main again;
#     RPO = 0 for configuration: the nodes share the database (committed
#           writes survive) and policy generations continue (B08).
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
DRILL="${1:-}"
WORK="${WORK:-${TMPDIR:-/tmp}/prx-waf-drill}"
OUT="${OUT:-$WORK/results}"

log() { printf '[drill] %s\n' "$*" >&2; }
die() { printf '[drill] FATAL: %s\n' "$*" >&2; exit 2; }
now() { python3 -c 'import time; print(f"{time.time():.3f}")'; }
secs() { python3 -c "import sys; print(f'{float(sys.argv[2]) - float(sys.argv[1]):.1f}')" "$1" "$2"; }

CONTAINER_CLI="${CONTAINER_CLI:-}"
if [ -z "$CONTAINER_CLI" ]; then
  if command -v podman >/dev/null 2>&1; then CONTAINER_CLI=podman
  elif command -v docker >/dev/null 2>&1; then CONTAINER_CLI=docker
  else die "need podman or docker"; fi
fi
command -v python3 >/dev/null 2>&1 || die "python3 is required"
command -v curl >/dev/null 2>&1 || die "curl is required"
mkdir -p "$WORK" "$OUT"

# Sign in and print an access token; the password goes on stdin.
login() {
  local api="$1" password="$2"
  python3 -c 'import json,sys; print(json.dumps({"username":"admin","password":sys.stdin.read().rstrip("\n")}))' \
      <<<"$password" \
    | curl -sf --max-time 10 -X POST "$api/api/auth/login" -H 'Content-Type: application/json' --data-binary @- \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["data"]["access_token"])'
}

# curl with the bearer token read from stdin, never in the argument list.
auth_curl() {
  local token="$1"; shift
  printf 'header = "Authorization: Bearer %s"\n' "$token" | curl -K - "$@"
}

# ── restore ──────────────────────────────────────────────────────────────────
drill_restore() {
  local waf_port="${WAF_PORT:-18601}" tls_port="${WAF_TLS_PORT:-18643}" api_port="${API_PORT:-18627}"
  local origin_port="${ORIGIN_PORT:-18688}" pg_port="${PG_PORT:-15601}"
  local image="${POSTGRES_IMAGE:-docker.io/library/postgres:16-alpine}"
  local bin="${PRXWAF_BIN:-$REPO_ROOT/target/release/prx-waf}"
  # Globals, not locals: the EXIT trap runs after this function returned.
  pg="${PG_CONTAINER:-prx-waf-drill-pg}"
  waf_pid=""
  origin_pid=""

  cleanup_restore() {
    local rc=$?
    if [ -n "$waf_pid" ]; then kill -9 "$waf_pid" 2>/dev/null || true; wait "$waf_pid" 2>/dev/null || true; fi
    if [ -n "$origin_pid" ]; then kill "$origin_pid" 2>/dev/null || true; wait "$origin_pid" 2>/dev/null || true; fi
    "$CONTAINER_CLI" rm -f -v "$pg" >/dev/null 2>&1 || true
    return $rc
  }
  trap cleanup_restore EXIT

  if [ ! -x "$bin" ]; then
    log "building prx-waf (release)"
    ( cd "$REPO_ROOT" && cargo build --release -p prx-waf >&2 )
  fi
  [ -x "$bin" ] || die "prx-waf binary not found: $bin"

  rand() { head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
  export DATABASE_URL="postgresql://prx_waf:prx_waf@127.0.0.1:$pg_port/prx_waf"
  JWT_SECRET="drill-$(rand)"; MASTER_KEY="drill-$(rand)"; ADMIN_PASSWORD="drill-$(rand)"
  export JWT_SECRET MASTER_KEY ADMIN_PASSWORD
  export RUST_LOG="${RUST_LOG:-warn}"
  export PRXWAF_OWASP_RULES_DIR="${PRXWAF_OWASP_RULES_DIR:-$REPO_ROOT/rules/owasp-crs}"
  local cfg="$WORK/drill.toml" backup
  backup="$WORK/backup-$(date -u +%Y%m%dT%H%M%SZ)"
  cat >"$cfg" <<EOF
[proxy]
listen_addr = "127.0.0.1:$waf_port"
listen_addr_tls = "127.0.0.1:$tls_port"
[api]
listen_addr = "127.0.0.1:$api_port"
[storage]
database_url = "$DATABASE_URL"
max_connections = 10
[metrics]
enabled = false
[geoip]
enabled = false
EOF

  start_pg() {
    "$CONTAINER_CLI" rm -f -v "$pg" >/dev/null 2>&1 || true
    "$CONTAINER_CLI" run -d --name "$pg" -e POSTGRES_USER=prx_waf -e POSTGRES_PASSWORD=prx_waf \
      -e POSTGRES_DB=prx_waf -p "127.0.0.1:$pg_port:5432" "$image" >/dev/null
    for _ in $(seq 1 120); do
      "$CONTAINER_CLI" exec "$pg" pg_isready -U prx_waf -d prx_waf >/dev/null 2>&1 && \
        "$CONTAINER_CLI" exec "$pg" psql -U prx_waf -d prx_waf -c 'SELECT 1' >/dev/null 2>&1 && return 0
      sleep 0.5
    done
    die "postgres did not become ready"
  }
  start_waf() {
    ( cd "$REPO_ROOT" && exec "$bin" --config "$cfg" run ) >>"$WORK/prx-waf.log" 2>&1 &
    waf_pid=$!
    for _ in $(seq 1 240); do
      curl -sf -o /dev/null "http://127.0.0.1:$api_port/ready" && return 0
      kill -0 "$waf_pid" 2>/dev/null || break
      sleep 0.25
    done
    tail -30 "$WORK/prx-waf.log" >&2
    die "prx-waf did not become ready"
  }
  add_site() {
    local token="$1" host="$2"
    auth_curl "$token" -sf -o /dev/null -X POST "http://127.0.0.1:$api_port/api/hosts" \
      -H 'Content-Type: application/json' \
      -d "{\"host\":\"$host\",\"port\":$waf_port,\"ssl\":false,\"guard_status\":true,\"remote_host\":\"127.0.0.1\",\"remote_port\":$origin_port,\"start_status\":true,\"log_only_mode\":false}"
  }
  # A site is matched on host and port, so the Host header carries the port;
  # a browser UA, since curl's own is refused as a scanner.
  proxied() {
    curl -s -o /dev/null -w '%{http_code}' -A "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0" \
      -H "Host: $1:$waf_port" "http://127.0.0.1:$waf_port/drill"
  }

  log "stack: postgres $pg, upstream :$origin_port, prx-waf :$waf_port (admin :$api_port)"
  python3 "$REPO_ROOT/tests/soak/soak.py" origin --port "$origin_port" >"$WORK/origin.log" 2>&1 &
  origin_pid=$!
  start_pg
  start_waf
  local token; token="$(login "http://127.0.0.1:$api_port" "$ADMIN_PASSWORD")"
  add_site "$token" "kept.drill.example"
  for _ in $(seq 1 40); do [ "$(proxied kept.drill.example)" = "200" ] && break; sleep 0.25; done
  [ "$(proxied kept.drill.example)" = "200" ] || die "the first site does not proxy"

  log "online backup into $backup"
  local t_backup0 t_backup1; t_backup0="$(now)"
  ( cd "$REPO_ROOT" && "$bin" --config "$cfg" backup -o "$backup" ) >"$WORK/backup.log" 2>&1 \
    || { cat "$WORK/backup.log" >&2; die "backup failed"; }
  t_backup1="$(now)"
  local snapshot_at
  snapshot_at="$(python3 -c 'import json,sys,datetime; m=json.load(open(sys.argv[1])); print(datetime.datetime.fromisoformat(m["database"]["snapshot_at"].replace("Z","+00:00")).timestamp())' "$backup/manifest.json")"

  sleep "${LOSS_WINDOW_SECS:-5}"
  add_site "$token" "lost.drill.example"
  local t_last_write; t_last_write="$(now)"
  [ "$(proxied lost.drill.example)" = "200" ] || sleep 1

  log "disaster: SIGKILL prx-waf, remove the database container and its data"
  local t_disaster; t_disaster="$(now)"
  kill -9 "$waf_pid"; wait "$waf_pid" 2>/dev/null || true; waf_pid=""
  "$CONTAINER_CLI" rm -f -v "$pg" >/dev/null

  log "recovery: empty database, restore, start"
  start_pg
  local t_db; t_db="$(now)"
  ( cd "$REPO_ROOT" && "$bin" --config "$cfg" restore -i "$backup" ) >"$WORK/restore.log" 2>&1 \
    || { cat "$WORK/restore.log" >&2; die "restore failed"; }
  local t_restored; t_restored="$(now)"
  start_waf
  local t_ready; t_ready="$(now)"
  for _ in $(seq 1 80); do [ "$(proxied kept.drill.example)" = "200" ] && break; sleep 0.25; done
  local t_proxy; t_proxy="$(now)"
  local kept lost; kept="$(proxied kept.drill.example)"; lost="$(proxied lost.drill.example)"
  token="$(login "http://127.0.0.1:$api_port" "$ADMIN_PASSWORD")"
  local sites; sites="$(auth_curl "$token" -sf "http://127.0.0.1:$api_port/api/hosts")"
  local has_kept=false has_lost=false
  grep -q 'kept.drill.example' <<<"$sites" && has_kept=true
  grep -q 'lost.drill.example' <<<"$sites" && has_lost=true

  local ok=true
  [ "$kept" = "200" ] && [ "$has_kept" = "true" ] && [ "$has_lost" = "false" ] || ok=false
  python3 - "$OUT/restore.json" <<PY
import json, sys
r = {
  "drill": "restore",
  "passed": "$ok" == "true",
  "backup_seconds": round($t_backup1 - $t_backup0, 1),
  "rto_seconds": round($t_proxy - $t_disaster, 1),
  "rto_breakdown_seconds": {
    "empty_database": round($t_db - $t_disaster, 1),
    "restore": round($t_restored - $t_db, 1),
    "start_to_ready": round($t_ready - $t_restored, 1),
    "ready_to_proxying": round($t_proxy - $t_ready, 1),
  },
  "rpo_seconds": round($t_disaster - $snapshot_at, 1),
  "writes_after_snapshot_lost": "$has_lost" == "false",
  "first_site_back": "$has_kept" == "true",
  "first_site_proxy_status": "$kept",
  "second_site_proxy_status": "$lost",
  "last_write_after_backup_s": round($t_last_write - $t_backup1, 1),
}
json.dump(r, open(sys.argv[1], "w"), indent=2)
print(json.dumps(r, indent=2))
PY
  {
    echo "# Restore drill"
    echo
    echo "- result: **$([ "$ok" = true ] && echo PASS || echo FAIL)**"
    echo "- RTO (disaster to proxying again): $(secs "$t_disaster" "$t_proxy") s — empty database $(secs "$t_disaster" "$t_db") s, restore $(secs "$t_db" "$t_restored") s, start to ready $(secs "$t_restored" "$t_ready") s, ready to proxying $(secs "$t_ready" "$t_proxy") s"
    echo "- RPO (disaster minus snapshot instant): $(secs "$snapshot_at" "$t_disaster") s; the site created after the backup is $([ "$has_lost" = false ] && echo gone, as expected || echo PRESENT)"
    echo "- backup took $(secs "$t_backup0" "$t_backup1") s with the WAF running"
    echo "- logs: $WORK/backup.log, $WORK/restore.log, $WORK/prx-waf.log"
  } >"$OUT/restore.md"
  cat "$OUT/restore.md"
  [ "$ok" = true ]
}

# ── failover ─────────────────────────────────────────────────────────────────
drill_failover() {
  local main="${MAIN_CONTAINER:-cluster-node-a}"
  local workers="${WORKER_CONTAINERS:-cluster-node-b cluster-node-c}"
  local main_api="${MAIN_API:-http://127.0.0.1:16827}"
  local worker_apis="${WORKER_APIS:-http://127.0.0.1:16828 http://127.0.0.1:16829}"
  local hold="${HOLD_SECS:-60}" max_wait="${MAX_WAIT_SECS:-120}"
  [ -n "${ADMIN_PASSWORD:-}" ] || die "ADMIN_PASSWORD (the cluster's admin password) is required"
  "$CONTAINER_CLI" inspect "$main" >/dev/null 2>&1 || die "container $main is not there: start the cluster first"

  local tokens=() api
  for api in $worker_apis; do
    tokens+=("$(login "$api" "$ADMIN_PASSWORD")") || die "cannot sign in to $api"
  done
  role_of() { # $1 = api, $2 = token
    auth_curl "$2" -sf --max-time 3 "$1/api/cluster/status" 2>/dev/null \
      | python3 -c 'import json,sys
try:
    d=json.load(sys.stdin); d=d.get("data",d); print(str(d.get("role","unknown")).lower())
except Exception:
    print("unknown")' || echo unknown
  }

  local probes="$WORK/failover-probes.csv"
  local expected_marker="${EXPECTED_MARKER:-ok}"
  local write_entry="${ADMIN_WRITE_ENTRY:-$main_api}"
  prober_pid=""
  echo "t,node,check,status,body" >"$probes"
  (
    while true; do
      t="$(now)"
      for w in $workers; do
        resp="$("$CONTAINER_CLI" exec "$w" sh -c "curl -s --max-time 2 -w '\n%{http_code}' -H 'Host: ${PROBE_HOST:-127.0.0.1}' http://127.0.0.1:80/ 2>/dev/null" || printf '\n000')"
        code="$(printf '%s' "$resp" | tail -n 1 | tr -d '\r\n')"
        body="$(printf '%s' "$resp" | sed '$d' | tr ',\r\n' '   ' | head -c 200)"
        echo "$t,$w,proxy,${code:-000},$body"
        code="$("$CONTAINER_CLI" exec "$w" curl -s -o /dev/null -w '%{http_code}' --max-time 2 http://127.0.0.1:9527/ready 2>/dev/null || echo 000)"
        echo "$t,$w,ready,${code:-000},"
      done
      sleep 1
    done
  ) >>"$probes" &
  prober_pid=$!
  trap '[ -n "$prober_pid" ] && kill "$prober_pid" 2>/dev/null; true' EXIT

  sleep 5
  log "SIGKILL $main"
  local t_kill; t_kill="$(now)"
  "$CONTAINER_CLI" kill --signal KILL "$main" >/dev/null
  local t_elect="" elected="" i=0 role
  while [ -z "$t_elect" ] && [ "$i" -lt "$max_wait" ]; do
    local n=0
    for api in $worker_apis; do
      role="$(role_of "$api" "${tokens[$n]}")"
      if [ "$role" = "main" ]; then t_elect="$(now)"; elected="$api"; break; fi
      n=$((n + 1))
    done
    [ -n "$t_elect" ] || { sleep 1; i=$((i + 1)); }
  done
  log "election: ${elected:-none} after $([ -n "$t_elect" ] && secs "$t_kill" "$t_elect" || echo "> $max_wait") s"

  # Post-failover writeback through original write entry + multi-node readback.
  local wb_target="${write_entry:-$elected}" wb_token="${tokens[0]}" wb_ok="false"
  local wb_key="dr-failover-probe-$(date -u +%s)"
  local max_written_seq=0 max_recovered_seq=0
  if [ -n "$elected" ]; then
    local n=0
    for api in $worker_apis; do
      if [ "$api" = "$elected" ]; then wb_token="${tokens[$n]}"; break; fi
      n=$((n + 1))
    done
    if auth_curl "$wb_token" -sf --max-time 5 -X POST "$wb_target/api/allow-ips" \
        -H 'Content-Type: application/json' \
        -d "{\"host_code\":\"${PROBE_HOST_CODE:-default}\",\"ip_cidr\":\"198.51.100.77/32\",\"comment\":\"$wb_key\"}" >/dev/null 2>&1; then
      wb_ok="true"
      max_written_seq=1
    fi
  fi

  local readback_json="[]"
  if [ "$wb_ok" = "true" ]; then
    sleep 3
    readback_json="$(python3 - "$wb_key" "$worker_apis" "${tokens[@]}" <<'PYRB'
import json, subprocess, sys
marker = sys.argv[1]
apis = sys.argv[2].split()
tokens = sys.argv[3:]
nodes = []
matched_all = True
for idx, (api, tok) in enumerate(zip(apis, tokens)):
    proc = subprocess.run(
        ["curl", "-sf", "--max-time", "5", "-H", f"Authorization: Bearer {tok}", f"{api}/api/allow-ips"],
        capture_output=True, text=True, check=False,
    )
    ok = proc.returncode == 0 and marker in proc.stdout
    matched_all = matched_all and ok
    nodes.append({"node_id": f"worker-{idx+1}", "api": api, "matched": ok})
print(json.dumps({"nodes": nodes, "recovered": 1 if (nodes and matched_all) else 0}))
PYRB
)"
    max_recovered_seq="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["recovered"])' "$readback_json")"
  fi

  sleep "$hold"

  log "starting $main again"
  local t_start; t_start="$(now)"
  "$CONTAINER_CLI" start "$main" >/dev/null
  local t_ready="" t_main="" main_token=""
  for _ in $(seq 1 "$max_wait"); do
    if [ -z "$t_ready" ] && curl -sf -o /dev/null --max-time 2 "$main_api/ready"; then
      t_ready="$(now)"
      main_token="$(login "$main_api" "$ADMIN_PASSWORD" || true)"
    fi
    if [ -n "$t_ready" ] && [ -n "$main_token" ] && [ "$(role_of "$main_api" "$main_token")" = "main" ]; then
      t_main="$(now)"; break
    fi
    sleep 1
  done
  sleep 5
  kill "$prober_pid" 2>/dev/null || true; wait "$prober_pid" 2>/dev/null || true; prober_pid=""

  # Assemble strict drill evidence and delegate final verdict exclusively to tests/dr/verdict.py.
  python3 - "$SCRIPT_DIR/verdict.py" "$probes" "$OUT/failover-evidence.json" "$OUT/failover.json" \
    "$t_kill" "${t_elect:-}" "$t_start" "${t_ready:-}" "${t_main:-}" \
    "$expected_marker" "$wb_ok" "$wb_target" "$readback_json" "$max_written_seq" "$max_recovered_seq" <<'PY'
import csv, importlib.util, json, sys
from pathlib import Path

(
    verdict_path, probes_path, evidence_out, result_out,
    t_kill, t_elect, t_start, t_ready, t_main,
    expected_marker, wb_ok, wb_target, readback_raw, max_written, max_recovered,
) = sys.argv[1:16]

spec = importlib.util.spec_from_file_location("dr_verdict", verdict_path)
verdict_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verdict_mod)

f = lambda v: float(v) if v else None
t_kill, t_elect, t_start, t_ready, t_main = map(f, (t_kill, t_elect, t_start, t_ready, t_main))
rows = list(csv.DictReader(open(probes_path, encoding="utf-8")))

# Pair proxy and ready probes per (timestamp, node) for verdict.py evaluation.
grouped = {}
gaps = {}
for node in sorted({r["node"] for r in rows}):
    for check in ("proxy", "ready"):
        series = [(float(r["t"]), r["status"]) for r in rows if r["node"] == node and r["check"] == check]
        worst, start, fails = 0.0, None, 0
        for t, s in series:
            code = verdict_mod.parse_http_status(s)
            bad = code is None or code != 200
            if bad:
                fails += 1
                start = t if start is None else start
            elif start is not None:
                worst, start = max(worst, t - start), None
        if start is not None and series:
            worst = max(worst, series[-1][0] - start)
        gaps[f"{node}.{check}"] = {"probes": len(series), "failed": fails, "longest_outage_s": round(worst, 1)}

for r in rows:
    key = (float(r["t"]), r["node"])
    slot = grouped.setdefault(key, {"t_s": float(r["t"]), "node": r["node"]})
    if r["check"] == "proxy":
        slot["status"] = r["status"]
        slot["body"] = r.get("body", "")
    elif r["check"] == "ready":
        slot["ready_status"] = r["status"]

readback_doc = json.loads(readback_raw) if readback_raw and readback_raw != "[]" else {"nodes": []}
evidence = {
    "expected_status": 200,
    "expected_marker": expected_marker,
    "fault_injected_at_s": t_kill,
    "max_rto_secs": 5.0,
    "max_allowed_lost_writes": 0,
    "min_probed_nodes": 2,
    "require_continuous_recovery": True,
    "probes": [grouped[k] for k in sorted(grouped)],
    "writeback": {
        "succeeded": wb_ok == "true",
        "entry": wb_target,
        "readback_nodes": readback_doc.get("nodes", []),
    },
    "watermark": {
        "max_written_seq": int(max_written),
        "max_recovered_seq": int(max_recovered),
    },
}
Path(evidence_out).write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
verdict = verdict_mod.evaluate_drill(evidence)
extra_reasons = list(verdict["reasons"])
if t_elect is None:
    extra_reasons.append("no worker was elected Main after fault injection")
if t_main is None:
    extra_reasons.append("restarted primary did not reclaim Main role")
final_verdict = "PASS" if (verdict["verdict"] == "PASS" and not extra_reasons) else "FAILED"
passed = final_verdict == "PASS"
r = {
    "drill": "failover",
    "verdict": final_verdict,
    "reasons": extra_reasons,
    "data_plane_rto_seconds": verdict["rto_secs"],
    "control_plane_rto_seconds": round(t_elect - t_kill, 1) if (t_elect and t_kill) else None,
    "main_back_ready_seconds": round(t_ready - t_start, 1) if (t_ready and t_start) else None,
    "main_back_main_seconds": round(t_main - t_start, 1) if (t_main and t_start) else None,
    "rpo_lost_writes": verdict["rpo_lost_writes"],
    "rpo_seconds": None,
    "probes": gaps,
    "passed": passed,
}
Path(result_out).write_text(json.dumps(r, indent=2) + "\n", encoding="utf-8")
print(json.dumps(r, indent=2))
PY
  python3 - "$OUT/failover.json" >"$OUT/failover.md" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
print("# Failover drill\n")
print(f"- result: **{'PASS' if r['passed'] else 'FAIL'}**")
print(f"- data plane: longest run of failed proxy probes on a worker {r['data_plane_rto_seconds']} s")
print(f"- control plane: a worker reported itself Main {r['control_plane_rto_seconds']} s after the kill")
print(f"- the killed Main was ready {r['main_back_ready_seconds']} s and Main again {r['main_back_main_seconds']} s after its start")
print(f"- RPO: {r['rpo_lost_writes']} lost write(s) (measured via monotonic sequence watermark)")
print()
print("| probe | probes | failed | longest outage (s) |\n|---|---|---|---|")
for k, g in r["probes"].items():
    print(f"| {k} | {g['probes']} | {g['failed']} | {g['longest_outage_s']} |")
PY
  cat "$OUT/failover.md"
  python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1]))["passed"] else 1)' "$OUT/failover.json"
}

case "$DRILL" in
  restore) drill_restore ;;
  failover) drill_failover ;;
  *) die "usage: $0 restore|failover" ;;
esac
