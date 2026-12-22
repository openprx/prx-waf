#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# Sylvode WAF End-to-End Cluster Test
#
# Spins up a 3-node cluster (1 main + 2 workers) using docker-compose.cluster.yml,
# then verifies:
#   1. All 3 nodes become healthy and both workers join the main with a join
#      token minted per worker through node-a `POST /api/cluster/token`. The join
#      is asserted from node-a's log (`Accepting JoinRequest` for node-b and
#      node-c, no `Rejecting JoinRequest` for them), not from the peer count:
#      a declared member that heartbeats is counted as a peer even when its join
#      was rejected.
#   2. The per-node certificate volumes: no worker holds the CA key or another
#      node's key.
#   3. node-a answers `GET /api/cluster/status` and holds the Main role.
#   4. Rule sync: a custom rule made on node-a with `POST /api/custom-rules`
#      blocks the matching request on both workers, `GET /api/cluster/policy` on
#      node-a reports both in sync, and deleting the rule lets the request pass
#      again. All nodes share one Postgres; see step 5 for what keeps a rule
#      that a worker read from the database from passing this check.
#   5. Stopping node-a triggers election; a new main is elected.
#   6. node-a starts again and becomes healthy (its role is logged, not checked).
#
# Prerequisites:
#   - cargo build --release (binary must exist at target/release/prx-waf)
#   - docker-compose or podman-compose installed
#   - curl and openssl installed
#
# Usage:
#   chmod +x tests/e2e-cluster.sh
#   ./tests/e2e-cluster.sh
#   E2E_CORRUPT_TOKEN=1 ./tests/e2e-cluster.sh   # negative self-check: node-c gets
#                                                # a corrupted token; must go RED
#
# WARNING: this script ends with `compose down -v` and its generated secrets
# override .env. It deletes the database and every certificate volume, including
# the CA. Never run it against a cluster you want to keep.
#
# Join tokens are bound to the first node that uses them (that node may present
# one again until it expires); each worker gets its own. Secrets are sent to curl
# on stdin, never in its argument list.
# ─────────────────────────────────────────────────────────────────────────────

set -euo pipefail

# ── Configuration ─────────────────────────────────────────────────────────────
COMPOSE_FILE="docker-compose.cluster.yml"
NODE_A_API="http://localhost:16827"
NODE_B_API="http://localhost:16828"
NODE_C_API="http://localhost:16829"

COMPOSE_CMD="${COMPOSE_CMD:-}"
if [ -z "$COMPOSE_CMD" ]; then
    if command -v podman-compose &>/dev/null; then
        COMPOSE_CMD="podman-compose"
    elif command -v docker-compose &>/dev/null; then
        COMPOSE_CMD="docker-compose"
    elif docker compose version &>/dev/null 2>&1; then
        COMPOSE_CMD="docker compose"
    else
        echo "ERROR: No compose tool found (tried podman-compose, docker-compose, docker compose)" >&2
        exit 1
    fi
fi

PASS=0
FAIL=0

# ── Helpers ───────────────────────────────────────────────────────────────────

log()  { echo "[$(date +%H:%M:%S)] $*"; }
pass() { echo "  [PASS] $*"; PASS=$((PASS + 1)); }
fail() { echo "  [FAIL] $*"; FAIL=$((FAIL + 1)); }

wait_healthy() {
    local name="$1"
    local url="$2"
    local max_wait="${3:-60}"
    local elapsed=0

    log "Waiting for $name to become healthy (max ${max_wait}s)..."
    while [ "$elapsed" -lt "$max_wait" ]; do
        if curl -sf --max-time 3 "$url/health" &>/dev/null; then
            pass "$name is healthy"
            return 0
        fi
        sleep 2
        elapsed=$((elapsed + 2))
    done
    fail "$name did not become healthy within ${max_wait}s"
    return 1
}

# docker-compose.cluster.yml refuses to start without real secrets. Unless the
# caller (or .env) supplies them, mint throwaway ones for this run: nothing
# outlives `down -v` in the cleanup trap, and none of them is printed.
rand_hex() { openssl rand -hex "$1"; }
export JWT_SECRET="${JWT_SECRET:-$(rand_hex 32)}"
export MASTER_KEY="${MASTER_KEY:-$(rand_hex 32)}"
export POSTGRES_PASSWORD="${POSTGRES_PASSWORD:-$(rand_hex 24)}"
export PRXWAF_DB_PASSWORD="${PRXWAF_DB_PASSWORD:-$(rand_hex 24)}"
# The admin password the nodes are seeded with. docker-compose.cluster.yml
# passes ADMIN_PASSWORD through to every node; the login helper below reuses it.
export ADMIN_PASSWORD="${ADMIN_PASSWORD:-$(rand_hex 16)}"
TOKEN=""
JOIN_TTL_MS="${JOIN_TTL_MS:-600000}"   # join tokens live 10 minutes
JOIN_WAIT="${JOIN_WAIT:-90}"           # bounded wait (s) for the workers to join

# Log in to one node and print its access token. `/api/cluster/status` sits
# behind the same authentication as every other read on the admin API, so an
# unauthenticated probe reads 401 as "unknown" and every role assertion below
# fails for a reason that has nothing to do with the cluster.
# The password goes to curl on stdin (the secret is hex, so no JSON escaping).
login() {
    local url="$1"
    printf '{"username":"admin","password":"%s"}' "$ADMIN_PASSWORD" \
        | curl -sf --max-time 10 \
            -X POST "$url/api/auth/login" \
            -H "Content-Type: application/json" \
            --data-binary @- 2>/dev/null \
        | grep -o '"access_token":"[^"]*"' | cut -d'"' -f4 || true
}

# curl with the admin bearer header read from a config on stdin, so the token
# never appears in the argument list. Arguments are passed through to curl.
auth_curl() {
    printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" | curl -K - "$@"
}

cluster_status() {
    local url="$1"
    auth_curl -sf --max-time 5 "$url/api/cluster/status" 2>/dev/null || echo "{}"
}

# Mint one join token on node-a (the main: it alone holds the CA key; the call
# needs the admin JWT). A token binds to the first node that uses it, so every
# worker gets its own. Prints the token, or nothing on failure.
mint_join_token() {
    auth_curl -sf --max-time 10 \
        -X POST "$NODE_A_API/api/cluster/token" \
        -H "Content-Type: application/json" \
        -d "{\"ttl_ms\":$JOIN_TTL_MS}" 2>/dev/null \
        | grep -o '"token":"[^"]*"' | cut -d'"' -f4 || true
}

# node-a's log with colour codes removed.
node_a_log() {
    $COMPOSE_CMD -f "$COMPOSE_FILE" logs node-a 2>&1 | sed $'s/\033\\[[0-9;]*m//g' || true
}

# Grep patterns over node-a's log. node-a is the authority: a worker that refuses
# another worker's JoinRequest ("this node is not the cluster Main") says nothing
# about the join, so only node-a's own log is read and that line never counts.
join_accepted_re() { printf 'Accepting JoinRequest.*from=%s( |$)' "$1"; }
join_rejected_re() { printf 'Rejecting JoinRequest.*from=%s( |$)' "$1"; }

# Does node-a's log ($1) show a token/membership rejection for worker $2?
# The "not the cluster Main" rejection is excluded.
join_rejected() {
    local lines
    lines="$(grep -E "$(join_rejected_re "$2")" <<<"$1" || true)"
    [ -n "$lines" ] && grep -Evq 'not the cluster Main' <<<"$lines"
}

# Assert the join handshakes themselves from node-a's log: an `Accepting
# JoinRequest` line for each worker, and no `Rejecting JoinRequest` for either
# after the workers were started. Bounded by $1 seconds; fails on the first
# rejection seen, naming the worker.
wait_joins() {
    local max_wait="$1"
    local started=$SECONDS
    local logs w missing rejected

    log "Waiting for node-a to accept the join of node-b and node-c (max ${max_wait}s)..."
    while [ "$((SECONDS - started))" -lt "$max_wait" ]; do
        logs="$(node_a_log)"
        missing=""; rejected=""
        for w in node-b node-c; do
            if join_rejected "$logs" "$w"; then
                rejected="$rejected $w"
            elif ! grep -Eq "$(join_accepted_re "$w")" <<<"$logs"; then
                missing="$missing $w"
            fi
        done
        if [ -n "$rejected" ]; then
            for w in $rejected; do
                fail "node-a rejected ${w}'s JoinRequest (see the 'Rejecting JoinRequest' lines in node-a's log below)"
            done
            return 1
        fi
        if [ -z "$missing" ]; then
            pass "node-a accepted the JoinRequest of node-b and node-c"
            return 0
        fi
        sleep 2
    done
    for w in $missing; do
        fail "node-a did not accept ${w}'s JoinRequest within ${max_wait}s"
    done
    return 1
}

# Secondary check only: node-a counts a declared member as a peer as soon as it
# heartbeats, joined or not, so this alone never proves a join (see wait_joins).
# Wait until node-a reports at least $1 cluster members; fail loudly otherwise.
wait_members() {
    local want="$1"
    local max_wait="$2"
    local elapsed=0 got=0

    log "Waiting for $want nodes to be members of the cluster (max ${max_wait}s)..."
    while [ "$elapsed" -lt "$max_wait" ]; do
        got="$(cluster_status "$NODE_A_API" | grep -o '"total_nodes":[0-9]*' | head -1 | cut -d: -f2 || true)"
        got="${got:-0}"
        if [ "$got" -ge "$want" ]; then
            pass "cluster has $got nodes (expected $want)"
            return 0
        fi
        sleep 2
        elapsed=$((elapsed + 2))
    done
    fail "only $got of $want nodes joined within ${max_wait}s: a worker did not join (see the container logs below)"
    return 1
}

# ── Rule sync ─────────────────────────────────────────────────────────────────

SYNC_SITE="rulesync.test"
SYNC_STATUS=418     # nothing else in the path answers this, so a block is the rule's
SYNC_WAIT="${SYNC_WAIT:-30}"   # bounded wait (s); a worker also pulls every 5 s

# Call the admin API of node-a: METHOD PATH [JSON body].
node_a_api() {
    if [ $# -gt 2 ]; then
        auth_curl -sf --max-time 10 -X "$1" "$NODE_A_API$2" -H "Content-Type: application/json" -d "$3" 2>/dev/null
    else
        auth_curl -sf --max-time 10 -X "$1" "$NODE_A_API$2" 2>/dev/null
    fi
}

# First string value of JSON field $1 on stdin.
json_string() { grep -o "\"$1\":\"[^\"]*\"" | head -1 | cut -d'"' -f4 || true; }

# Status that the proxy of worker $1 gives the request the test rule matches.
# The compose file publishes no proxy port for the workers, so ask inside.
worker_status() {
    $COMPOSE_CMD -f "$COMPOSE_FILE" exec -T "$1" \
        curl -s -o /dev/null -w 'status=%{http_code}' --max-time 5 \
        -A 'Mozilla/5.0 (X11; Linux x86_64) rule-sync-check' -H "Host: $SYNC_SITE" \
        'http://localhost:80/ui/index.html?m=rulesync.' 2>/dev/null \
        | grep -o 'status=[0-9]*' | cut -d= -f2 || true
}

# Does node-a's policy view ($2) show worker $1 at the Main's state, in the
# Main's current session, for every policy kind?
worker_in_sync() {
    local node
    node="$(grep -o "\"node_id\":\"$1\"[^[]*" <<<"$2" | head -1 || true)"
    grep -q '"session_current":true' <<<"$node" && grep -q '"in_sync":true' <<<"$node"
}

# Wait until both workers answer $1 and node-a reports them in sync; $2 says
# what that shows. One PASS or FAIL per worker.
wait_workers() {
    local want="$1" what="$2" started=$SECONDS
    local pending="node-b node-c" left w got policy sync

    while :; do
        policy="$(node_a_api GET /api/cluster/policy || true)"
        left=""
        for w in $pending; do
            got="$(worker_status "$w")"
            if [ "$got" = "$want" ] && worker_in_sync "$w" "$policy"; then
                pass "$w: $what (status $got, in sync after $((SECONDS - started))s)"
            else
                left="$left $w"
            fi
        done
        pending="$left"
        [ -n "$pending" ] || return 0
        [ "$((SECONDS - started))" -lt "$SYNC_WAIT" ] || break
        sleep 1
    done
    for w in $pending; do
        got="$(worker_status "$w")"
        sync="not in sync"
        if worker_in_sync "$w" "$policy"; then sync="in sync"; fi
        fail "$w: not so within ${SYNC_WAIT}s: $what (status '${got:-none}', expected $want; $sync)"
    done
    return 1
}

test_rule_sync() {
    local site_code rule_id

    # Only the custom rule may decide: the bot and rate detectors would answer
    # a client that polls.
    site_code="$(node_a_api POST /api/hosts "{
        \"host\":\"$SYNC_SITE\",\"port\":80,\"ssl\":false,\"guard_status\":true,
        \"remote_host\":\"node-a\",\"remote_port\":9527,\"start_status\":true,\"log_only_mode\":false,
        \"defense_config\":{\"bot\":false,\"cc\":false,\"scan\":false,\"sqli\":true,\"xss\":true,\"rce\":true,
            \"sensitive\":true,\"dir_traversal\":true,\"owasp_set\":true}}" | json_string code)"
    if [ -z "$site_code" ]; then
        fail "POST /api/hosts on node-a returned no site code"
        return 1
    fi
    wait_workers 200 "the request passes before the rule exists" || true

    rule_id="$(node_a_api POST /api/custom-rules "{
        \"host_code\":\"$site_code\",\"name\":\"e2e rule sync\",\"priority\":1,\"enabled\":true,
        \"condition_op\":\"and\",\"action\":\"block\",\"action_status\":$SYNC_STATUS,
        \"conditions\":[{\"field\":\"query\",\"operator\":\"contains\",\"value\":\"m=rulesync.\"}]}" \
        | json_string id)"
    if [ -z "$rule_id" ]; then
        fail "POST /api/custom-rules on node-a returned no rule id"
        return 1
    fi
    wait_workers "$SYNC_STATUS" "a rule created on node-a blocks the request" || true

    if ! node_a_api DELETE "/api/custom-rules/$rule_id" >/dev/null; then
        fail "DELETE /api/custom-rules/$rule_id on node-a failed"
        return 1
    fi
    wait_workers 200 "deleting the rule on node-a lets the request pass again" || true
}

get_cluster_role() {
    cluster_status "$1" | grep -o '"role":"[^"]*"' | head -1 | cut -d'"' -f4 || echo "unknown"
}

# Last 50 lines of each node's log, one node at a time so node-a is never lost in
# an interleaved dump. Join tokens are redacted.
dump_logs() {
    local n
    log "Container logs (last 50 lines each):"
    for n in node-a node-b node-c; do
        log "--- $n ---"
        $COMPOSE_CMD -f "$COMPOSE_FILE" logs --tail=50 "$n" 2>&1 \
            | sed -E 's/v2\.[A-Za-z0-9._-]+/v2.<redacted>/g' || true
    done
    LOGS_SHOWN=1
}

cleanup() {
    local rc=$?
    if [ "$rc" -ne 0 ] && [ "$FAIL" -gt 0 ] && [ "${LOGS_SHOWN:-0}" -eq 0 ]; then
        dump_logs
    fi
    log "Cleaning up..."
    $COMPOSE_CMD -f "$COMPOSE_FILE" down -v 2>/dev/null || true
}
trap cleanup EXIT

# ── Pre-flight checks ─────────────────────────────────────────────────────────

log "=== Sylvode WAF Cluster E2E Test ==="
log ""

if [ ! -f "target/release/prx-waf" ]; then
    log "Binary not found. Building..."
    ~/.cargo/bin/cargo build --release -p prx-waf
fi

log "Using compose command: $COMPOSE_CMD"
log ""

# ── Step 0: Generate cluster certificates ────────────────────────────────────

log "Step 0: Generating cluster certificates..."
$COMPOSE_CMD -f "$COMPOSE_FILE" run --rm cluster-init
pass "Cluster certificates generated"
log ""

# ── Step 1: Start the main ────────────────────────────────────────────────────

# Workers cannot join from `up -d` alone: the main refuses a worker that does
# not present a join token the main itself minted. So start the main first, mint
# the tokens, then start the workers with them.
log "Step 1: Starting node-a (main) and its database..."
$COMPOSE_CMD -f "$COMPOSE_FILE" up -d node-a
wait_healthy "node-a (main)" "$NODE_A_API" 90 || exit 1

# One admin token for the whole run: the three nodes share the JWT secret, so a
# token minted by node-a is accepted by node-b and node-c after node-a is stopped.
TOKEN="$(login "$NODE_A_API")"
if [ -n "$TOKEN" ]; then
    pass "logged in to node-a as admin"
else
    fail "could not log in to node-a as admin; cannot mint join tokens"
    exit 1
fi
log ""

# ── Step 2: Mint one join token per worker and start the workers ─────────────

log "Step 2: Minting join tokens on node-a and starting the workers..."
PRXWAF_CLUSTER_JOIN_TOKEN_B="$(mint_join_token)"
PRXWAF_CLUSTER_JOIN_TOKEN_C="$(mint_join_token)"
if [ -z "$PRXWAF_CLUSTER_JOIN_TOKEN_B" ] || [ -z "$PRXWAF_CLUSTER_JOIN_TOKEN_C" ]; then
    fail "POST /api/cluster/token on node-a returned no token (node-a is not the main, or lacks the CA key)"
    exit 1
fi
if [ "$PRXWAF_CLUSTER_JOIN_TOKEN_B" = "$PRXWAF_CLUSTER_JOIN_TOKEN_C" ]; then
    fail "node-a minted the same join token twice; tokens must be unique per worker"
    exit 1
fi
# Negative self-check: corrupt node-c's token; the join assertions below must
# then fail and the whole run must end red.
if [ "${E2E_CORRUPT_TOKEN:-0}" = "1" ]; then
    log "E2E_CORRUPT_TOKEN=1: corrupting node-c's join token on purpose (expect FAIL)"
    PRXWAF_CLUSTER_JOIN_TOKEN_C="v2.corrupted"
fi
# docker-compose.cluster.yml hands these to node-b and node-c as
# PRXWAF_CLUSTER_JOIN_TOKEN. Never printed.
export PRXWAF_CLUSTER_JOIN_TOKEN_B PRXWAF_CLUSTER_JOIN_TOKEN_C
pass "minted one join token per worker (ttl ${JOIN_TTL_MS} ms)"
$COMPOSE_CMD -f "$COMPOSE_FILE" up -d node-b node-c
wait_healthy "node-b (worker1)" "$NODE_B_API" 60 || true
wait_healthy "node-c (worker2)" "$NODE_C_API" 60 || true
wait_joins "$JOIN_WAIT" || true
wait_members 3 "$JOIN_WAIT" || true
# The tokens have done their job; do not keep them in this shell's environment.
unset PRXWAF_CLUSTER_JOIN_TOKEN_B PRXWAF_CLUSTER_JOIN_TOKEN_C
log ""

# ── Step 2b: Per-node key separation ─────────────────────────────────────────

log "Step 2b: Verifying per-node certificate volumes..."
for node in node-b node-c; do
    others=""
    for other in node-a node-b node-c; do
        [ "$other" = "$node" ] || others="$others /certs/$other.key"
    done
    if $COMPOSE_CMD -f "$COMPOSE_FILE" exec -T "$node" sh -c \
        "test ! -e /certs/cluster-ca.key && for f in $others; do test ! -e \$f || exit 1; done"; then
        pass "$node holds neither the CA key nor another node's key"
    else
        fail "$node can read the CA key or another node's key"
    fi
done
if $COMPOSE_CMD -f "$COMPOSE_FILE" exec -T node-a sh -c \
    'test -e /certs/cluster-ca.key && test -z "$(find /certs -type f ! -perm 600)"'; then
    pass "node-a holds the CA key and every key file is mode 0600"
else
    fail "node-a is missing the CA key, or a certificate file is not mode 0600"
fi
log ""

# ── Step 3: Verify cluster API responds ──────────────────────────────────────

log "Step 3: Verifying cluster status API..."
STATUS_A=$(cluster_status "$NODE_A_API")
if echo "$STATUS_A" | grep -q '"node_id"'; then
    pass "node-a cluster status API responds"
else
    fail "node-a cluster status API did not return expected data"
fi
log ""

# ── Step 4: Node roles ────────────────────────────────────────────────────────

log "Step 4: Verifying node roles..."
ROLE_A=$(get_cluster_role "$NODE_A_API")
log "  node-a role: $ROLE_A"
if [ "$ROLE_A" = "Main" ] || [ "$ROLE_A" = "main" ]; then
    pass "node-a has Main role"
else
    fail "node-a role is '$ROLE_A', expected 'Main'"
fi
log ""

# ── Step 5: Rule sync ─────────────────────────────────────────────────────────

log "Step 5: Testing rule sync (create and delete a rule on the main, ask the workers)..."

# All three nodes use one Postgres, so a rule that a worker has in its own
# listing proves nothing: the row is there with or without cluster sync. This
# step asks the workers' proxies instead, and the order of the checks rules out
# the copy a worker reads from the database:
#   - it reads that copy once, at start. The rule is created after both workers
#     are up, so it cannot have been in it.
#   - it stops evaluating that copy once it has applied a sync of the Main's
#     current session, which the first check here waits for ("in sync").
# The deletion is the same check the other way round.
test_rule_sync || true
log ""

# ── Step 6: Election test ─────────────────────────────────────────────────────

log "Step 6: Testing election (stop node-a, verify new main elected)..."

# Stop node-a (the current main)
log "  Stopping node-a (current main)..."
$COMPOSE_CMD -f "$COMPOSE_FILE" stop node-a

# Wait for election to complete (timeout_max_ms=300ms + phi-accrual detection)
log "  Waiting 10s for election to complete..."
sleep 10

# Check if node-b or node-c became main
ROLE_B=$(get_cluster_role "$NODE_B_API")
ROLE_C=$(get_cluster_role "$NODE_C_API")
log "  node-b role after election: $ROLE_B"
log "  node-c role after election: $ROLE_C"

if [ "$ROLE_B" = "Main" ] || [ "$ROLE_B" = "main" ] \
   || [ "$ROLE_C" = "Main" ] || [ "$ROLE_C" = "main" ]; then
    pass "New main elected after node-a stopped"
else
    # Election may be in progress or cluster API might not show the role yet.
    # Check cluster status for any indication of a new main.
    STATUS_B=$(curl -sf --max-time 5 "$NODE_B_API/api/cluster/status" 2>/dev/null || echo "{}")
    if echo "$STATUS_B" | grep -qi '"main"'; then
        pass "New main detected via cluster status API"
    else
        fail "No new main elected after node-a stopped (got: role_b=$ROLE_B, role_c=$ROLE_C)"
    fi
fi
log ""

# ── Step 7: Rejoin test ───────────────────────────────────────────────────────

log "Step 7: Testing node rejoin (restart node-a, the configured Main)..."
$COMPOSE_CMD -f "$COMPOSE_FILE" start node-a
wait_healthy "node-a (rejoining)" "$NODE_A_API" 60

ROLE_A_AFTER=$(get_cluster_role "$NODE_A_API")
log "  node-a role after rejoin: $ROLE_A_AFTER"
# node-a is the configured Main and holds the CA key: on restart it takes the Main
# role back (newer epoch) instead of coming back as a worker. The role is only
# logged here; asserting it belongs to B27.
pass "node-a restarted and is healthy again (role: $ROLE_A_AFTER)"
log ""

# ── Summary ───────────────────────────────────────────────────────────────────

log "=== Test Summary ==="
log "  PASS: $PASS"
log "  FAIL: $FAIL"
log ""

if [ "$FAIL" -gt 0 ]; then
    log "RESULT: FAILED ($FAIL failure(s))"
    log ""
    dump_logs
    exit 1
else
    log "RESULT: ALL TESTS PASSED"
    exit 0
fi
