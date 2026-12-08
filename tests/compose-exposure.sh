#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# Static check of the shipped compose files for the exposure defects fixed in
# the compose-defaults batch. No container runtime is needed.
#
# Fails (exit 1) when a file:
#   1. publishes a Postgres port (a `ports:` entry on a service named postgres),
#   2. publishes the admin port (container 9527) on a non-loopback address,
#   3. carries a literal secret (JWT_SECRET, MASTER_KEY, ADMIN_PASSWORD,
#      POSTGRES_PASSWORD, PRXWAF_DB_PASSWORD, join token) instead of `${VAR:?}`,
#   4. mounts a volume holding the CA key into a worker node (cluster file: any
#      worker volume that is also mounted by another node or by cluster-init's
#      scratch, or one shared volume for all nodes),
#   5. hands a service a DATABASE_URL that uses the superuser (`prx_waf:`).
#
# Usage:  tests/compose-exposure.sh [file ...]
#         default: every docker-compose*.yml except docker-compose.test.yml and
#         docker-compose.build.yml (the test file is the one place that is
#         allowed a throwaway password, and it is checked for loopback only).
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

cd "$(dirname "$0")/.."

if [ "$#" -gt 0 ]; then
    FILES=("$@")
else
    FILES=(docker-compose.yml docker-compose.firedrill.yml docker-compose.cluster.yml docker-compose.test.yml)
fi

FAILS=0
for f in "${FILES[@]}"; do
    [ -f "$f" ] || { echo "MISSING $f"; FAILS=$((FAILS + 1)); continue; }
    out="$(python3 -I - "$f" <<'PY'
import re, sys

path = sys.argv[1]
is_test = path.endswith("docker-compose.test.yml")
lines = open(path, encoding="utf-8").read().split("\n")

problems = []
service = None
section = None          # key at 4-space indent inside a service
in_services = False
node_volumes = {}       # service -> list of volume names mounted
for i, raw in enumerate(lines, 1):
    line = raw.split("  #")[0] if "  #" in raw else raw
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        continue
    indent = len(line) - len(line.lstrip(" "))
    if indent == 0:
        in_services = stripped == "services:"
        service = None
        continue
    if not in_services:
        continue
    if indent == 2 and stripped.endswith(":"):
        service, section = stripped[:-1], None
        continue
    if service is None:
        continue
    if indent == 4:
        m = re.match(r"([A-Za-z_]+):", stripped)
        section = m.group(1) if m else None
    item = stripped[2:].strip().strip('"').strip("'") if stripped.startswith("- ") else None

    # 1. published Postgres port
    if section == "ports" and item and service == "postgres":
        if not (is_test and item.startswith("127.0.0.1:")):
            problems.append(f"{path}:{i}: postgres publishes a port ({item})")
    # 2. admin port on a non-loopback address
    if section == "ports" and item and re.search(r":9527$", item):
        if not (item.startswith(("127.0.0.1:", "[::1]:", "localhost:", "${ADMIN_BIND_ADDR:-127.0.0.1}:"))):
            problems.append(f"{path}:{i}: admin port published on a non-loopback address ({item})")
    # 3. literal secrets (environment as mapping)
    m = re.match(r"(JWT_SECRET|MASTER_KEY|ADMIN_PASSWORD|POSTGRES_PASSWORD|PRXWAF_DB_PASSWORD|PRXWAF_CLUSTER_JOIN_TOKEN\w*|PRXWAF_CLUSTER_CA_PASSPHRASE)\s*:\s*(.*)$", stripped)
    if m and section == "environment":
        val = m.group(2).strip().strip('"').strip("'")
        if val and not val.startswith("${") and not is_test:
            problems.append(f"{path}:{i}: literal value for {m.group(1)}")
        if val.startswith("${") and ":?" not in val and m.group(1) in ("JWT_SECRET", "MASTER_KEY", "POSTGRES_PASSWORD", "PRXWAF_DB_PASSWORD") and not is_test:
            problems.append(f"{path}:{i}: {m.group(1)} has a default instead of ${{VAR:?}}")
    # 5. superuser DATABASE_URL
    m = re.match(r"DATABASE_URL\s*:\s*(.*)$", stripped)
    if m and re.search(r"://prx_waf:", m.group(1)):
        problems.append(f"{path}:{i}: DATABASE_URL uses the superuser role prx_waf")
    # volumes per service
    if section == "volumes" and item:
        src = item.split(":")[0]
        if not src.startswith((".", "/")):
            node_volumes.setdefault(service, []).append((src, item))

# 4. CA key in a worker: a worker (node-b/node-c style) volume must not be
#    shared with node-a or with cluster-init's scratch, and workers must not
#    all mount one volume.
workers = [s for s in node_volumes if re.fullmatch(r"node-[b-z]", s)]
main = node_volumes.get("node-a", [])
main_vols = {v for v, _ in main}
# cluster-init's private volumes: mounted by it and by no node.
node_mounted = {v for n, vols in node_volumes.items() if n != "cluster-init" for v, _ in vols}
scratch = {v for v, _ in node_volumes.get("cluster-init", [])} - node_mounted
for w in workers:
    for v, item in node_volumes[w]:
        if v in main_vols or v in scratch:
            problems.append(f"{path}: worker {w} mounts volume {v}, which holds the CA key (shared with node-a or cluster-init)")
    for other in workers:
        if other != w:
            shared = {v for v, _ in node_volumes[w]} & {v for v, _ in node_volumes[other]}
            if shared:
                problems.append(f"{path}: workers {w} and {other} share volume(s) {sorted(shared)}")

for p in problems:
    print(p)
sys.exit(1 if problems else 0)
PY
    )" && rc=0 || rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "PASS $f"
    else
        echo "FAIL $f"
        echo "$out" | sed 's/^/    /'
        FAILS=$((FAILS + 1))
    fi
done

[ "$FAILS" -eq 0 ]
