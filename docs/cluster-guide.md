# Sylvode WAF Cluster Guide

## Overview

Sylvode WAF clustering enables multiple WAF instances to form a self-organizing mesh
network. Nodes communicate over **QUIC** (TLS 1.3 mTLS) on port 16851.

```
Node A (Main) ◄───► Node B (Worker)
     ▲                     ▲
     └───────────────► Node C (Worker)
```

One node is elected **Main** and serves as the control plane:
- Holds the PostgreSQL database connection
- Distributes rules to all workers
- Aggregates attack logs from workers

**Workers** are data-plane nodes:
- Maintain in-memory rule cache (synced from main)
- Process traffic independently
- Forward write operations to main

---

## Quick Start (3-Node Docker Cluster)

### Prerequisites

- Docker Compose / Podman Compose v1.3+
- Rust toolchain (for building the binary)

### 1. Build the binary

```bash
~/.cargo/bin/cargo build --release
```

### 2. Generate cluster certificates

Certificates are generated once. The `cluster-init` service keeps the CA and
every key in a private scratch volume and installs, with mode 0600, a separate
volume per node holding only what that node needs: `node-a` gets the CA
certificate, the CA key and its own key pair (the main needs the CA key to
verify join tokens); `node-b` and `node-c` get the CA certificate and their own
key pair only. No node can read another node's key, and the workers cannot read
the CA key. Re-running `cluster-init` keeps the existing CA. To rotate the PKI on purpose,
stop the nodes, remove only the volumes `<project>_cluster_ca_scratch` and
`<project>_cluster_certs_a`, `_b`, `_c` (`docker volume rm` or `podman volume
rm`), and run `cluster-init` again. Do not use `down -v` for this: it also
deletes the database volume. If you are upgrading a cluster created with the
old single shared certificate volume, run `cluster-init` (it mints a new CA
into the new scratch volume), start the cluster, then remove the old
`<project>_cluster_certs` volume by name; it still holds the old CA key and
every node key. Copy `.env.example` to
`.env` first: the compose file refuses to start without `JWT_SECRET`,
`MASTER_KEY`, `POSTGRES_PASSWORD`, `PRXWAF_DB_PASSWORD` and `ADMIN_PASSWORD`,
and takes one join token per worker (`PRXWAF_CLUSTER_JOIN_TOKEN_B`, `_C`).

```bash
# With podman-compose
podman-compose -f docker-compose.cluster.yml run --rm cluster-init

# With docker compose
docker compose -f docker-compose.cluster.yml run --rm cluster-init
```

Output:
```
Generated cluster CA:
  Cert: /certs/cluster-ca.pem
  Key:  /certs/cluster-ca.key (keep this secret)

  Node 'node-a':
    Cert: /certs/node-a.pem
    Key:  /certs/node-a.key
  Node 'node-b':
    ...
  Node 'node-c':
    ...
```

### 3. Start the cluster

A worker cannot join from a plain `up -d`: the join handshake needs a join token
minted by the main. (The token gates the handshake and its answer, not the whole
cluster: a declared member with a valid node certificate can still heartbeat and
sync rules without one. The admission boundary today is the node certificate plus
`cluster.members`; closing that gap is tracked separately.) Tokens are signed with
the CA key, which only `node-a` holds. A token binds to the first worker that uses
it; that worker may present it again, for example after a restart, until it
expires, and no other node can use it. Mint one token per worker. Start the main
first, mint the tokens through its admin API, then start the workers with them.
Run this on the cluster host. Secrets are read without echo and handed to curl on
stdin, so they never appear in a process listing or in shell history:

```bash
# 1. Start the main (and the database) and wait until it is healthy.
podman-compose -f docker-compose.cluster.yml up -d node-a
until curl -sf http://127.0.0.1:16827/health >/dev/null; do sleep 2; done

# 2. Log in to the main as admin and keep the access token.
read -rs -p 'Admin password: ' ADMIN_PASSWORD; echo
esc=$(printf '%s' "$ADMIN_PASSWORD" | sed 's/\\/\\\\/g; s/"/\\"/g')
ADMIN_JWT=$(printf '{"username":"admin","password":"%s"}' "$esc" \
    | curl -sf -X POST http://127.0.0.1:16827/api/auth/login \
        -H 'Content-Type: application/json' --data-binary @- \
    | grep -o '"access_token":"[^"]*"' | cut -d'"' -f4)
unset esc
[ -n "$ADMIN_JWT" ] || { echo 'login failed' >&2; return 1 2>/dev/null || exit 1; }

# 3. Mint one join token per worker (ttl_ms is the lifetime; default 1 hour).
mint() {
    printf 'header = "Authorization: Bearer %s"\n' "$ADMIN_JWT" \
        | curl -sf -K - -X POST http://127.0.0.1:16827/api/cluster/token \
            -H 'Content-Type: application/json' -d '{"ttl_ms":600000}' \
        | grep -o '"token":"[^"]*"' | cut -d'"' -f4
}
PRXWAF_CLUSTER_JOIN_TOKEN_B=$(mint)
PRXWAF_CLUSTER_JOIN_TOKEN_C=$(mint)
[ -n "$PRXWAF_CLUSTER_JOIN_TOKEN_B" ] && [ -n "$PRXWAF_CLUSTER_JOIN_TOKEN_C" ] \
    || { echo 'token mint failed' >&2; return 1 2>/dev/null || exit 1; }
export PRXWAF_CLUSTER_JOIN_TOKEN_B PRXWAF_CLUSTER_JOIN_TOKEN_C

# 4. Start the workers; the compose file passes each token to its worker as
#    PRXWAF_CLUSTER_JOIN_TOKEN (cluster.join_token).
podman-compose -f docker-compose.cluster.yml up -d node-b node-c

# 5. Confirm the joins in the main's log, then drop the secrets from this shell.
podman logs cluster-node-a 2>&1 | grep -E 'JoinRequest'   # Accepting ... from=node-b / node-c
unset ADMIN_PASSWORD ADMIN_JWT PRXWAF_CLUSTER_JOIN_TOKEN_B PRXWAF_CLUSTER_JOIN_TOKEN_C
```

The route exists on every node, and needs the admin login; it refuses with 404 on
a node that has no CA key. Treat a join token as a credential: do not log it, and
let it expire. A worker restarted after its token expired needs a fresh token. If
you would rather keep the tokens in `.env` as `PRXWAF_CLUSTER_JOIN_TOKEN_B` and
`_C`, give the file mode 0600 and delete those lines once the workers have joined.
Join tokens, like `JWT_SECRET`, `MASTER_KEY` and the admin password, are passed to
the containers as environment variables, so they are visible through
`podman inspect` (and podman-compose hands them to podman as `-e` arguments while
it creates the containers): restrict access to the container host, and do not run
compose with `--verbose` on a production host. `tests/e2e-cluster.sh` follows the
same sequence with per-run generated secrets, asserts the joins from the main's
log, and fails if the workers do not join within a bounded wait.

### 4. Verify the cluster is healthy

```bash
# All 3 nodes should respond
curl -s http://localhost:16827/health    # node-a (main)
curl -s http://localhost:16828/health    # node-b (worker)
curl -s http://localhost:16829/health    # node-c (worker)

# Check cluster topology
curl -s http://localhost:16827/api/cluster/status | python3 -m json.tool
```

### 5. Access the Admin UI

Open http://localhost:16827/ui/ in your browser.

Default credentials: `admin` / the `ADMIN_PASSWORD` from your `.env`

The Cluster section (sidebar) shows:
- Node topology and health
- Current main node and election term
- Rule sync status per worker
- Join token management

### 6. Run the end-to-end test

> **Warning:** `tests/e2e-cluster.sh` ends with `compose down -v` and its generated
> secrets override `.env`. It deletes the database and every certificate volume,
> including the CA. Never run it against a cluster you want to keep.

```bash
./tests/e2e-cluster.sh
```

It starts the three nodes, checks the joins, the per-node key separation and the
roles, checks that a custom rule made on the Main takes effect on both workers and
stops doing so when it is deleted, and then stops the Main and expects a new one to
be elected.

---

## Configuration Reference

### Minimal cluster config (Main node)

```toml
[cluster]
enabled     = true
node_id     = "node-a"           # unique per node; auto-generated if empty
role        = "main"             # "main" | "worker" | "auto"
listen_addr = "0.0.0.0:16851"
members     = ["node-a", "node-b", "node-c"]
# Pinned mesh: dial every other member (see "Topology and failover").
seeds       = ["node-b@node-b:16851", "node-c@node-c:16851"]

[cluster.crypto]
ca_cert       = "/certs/cluster-ca.pem"
ca_key        = "/certs/cluster-ca.key"   # only main node needs the CA key
node_cert     = "/certs/node-a.pem"
node_key      = "/certs/node-a.key"
auto_generate = false
```

### Minimal cluster config (Worker node)

```toml
[cluster]
enabled     = true
node_id     = "node-b"
role        = "worker"
listen_addr = "0.0.0.0:16851"
members     = ["node-a", "node-b", "node-c"]
seeds       = ["node-a@node-a:16851", "node-c@node-c:16851"]   # or IPs: "node-a@10.0.0.1:16851"

[cluster.crypto]
ca_cert       = "/certs/cluster-ca.pem"
ca_key        = ""               # workers do NOT need the CA key
node_cert     = "/certs/node-b.pem"
node_key      = "/certs/node-b.key"
auto_generate = false
```

### IPv6

Both address forms are supported, and the two keys are independent — a node may
listen on one family and dial peers on the other.

```toml
[cluster]
listen_addr = "[::]:16851"                 # or "[2001:db8::10]:16851"
seeds       = ["node-a@[2001:db8::1]:16851"]   # brackets are required
```

* `listen_addr` is parsed with `SocketAddr::parse`, so `[::]`, `[::1]` and a
  bracketed global literal all work. On a host with `net.ipv6.bindv6only = 0`
  (the Linux default) a `[::]` listener also accepts IPv4 peers, which then
  appear as `::ffff:a.b.c.d`.
* `seeds` entries are resolved with `getaddrinfo`, so a bracketed IPv6 literal,
  an IPv4 literal or a hostname are all accepted. **Use the brackets.**
  Unbracketed `2001:db8::1:16851` is ambiguous with `host:port`; glibc happens
  to split it at the last colon, other resolvers reject it and the seed stays
  unreachable, with a warning.
* A seed name is looked up before every connection attempt, so the nodes may
  start in any order and a node may come back under another address. A name that
  does not resolve is looked up again after 0.5 s, then less often, up to every
  5 s; the log says so once, and again every hour. When the lookup of a name
  that resolved before fails, the node dials its last known address.
* The outbound QUIC socket binds to the address family of the seed being
  dialled — `0.0.0.0:0` for an IPv4 peer, `[::]:0` for an IPv6 one. Each seed
  gets its own client and its own socket, so a cluster whose members are split
  across both families needs no special configuration. (Before v0.2.58 this
  socket was hardcoded to `0.0.0.0:0`, which made every IPv6 seed undialable.)

### Auto-generate mode (development / single-node testing)

Set `auto_generate = true` to have each node generate its own in-memory CA and
node certificate. This is only useful for development and testing where all nodes
run in the same process or share a test CA.

```toml
[cluster.crypto]
auto_generate = true    # generates ephemeral CA + node cert on every start
```

> **Note:** With `auto_generate = true`, each node generates a *different* CA, so
> mTLS between nodes will fail unless they share a CA via a shared volume or
> a proper certificate provisioning step.

### Full configuration reference

```toml
[cluster]
# Enable clustering. Default: false — zero behavior change for standalone.
enabled = true

# Unique node identifier. Auto-generated from random suffix if empty.
node_id = ""

# Role: "auto" | "main" | "worker"
# "auto" — starts as Worker and participates in Raft-lite election.
role = "auto"

# QUIC listen address for inter-node communication.
listen_addr = "0.0.0.0:16851"

# Static seed nodes: `host:port`, or `node_id@host:port` to pin the identity
# the link must authenticate as (recommended; a link that answers with another
# identity is closed). Supports IP addresses and hostnames. A malformed entry,
# or a pinned id outside `members`, fails startup.
seeds = ["node-a@10.0.0.1:16851", "node-c@10.0.0.3:16851"]

# Declared membership. Fixes the quorum size and who may join and vote.
members = ["node-a", "node-b", "node-c"]

# Members that may stand for election and be followed as Main. Empty = every
# declared member. Every entry must be in `members`. List the nodes that hold
# the database and do not face the internet.
main_eligible = []

# Breadth guard on synced allow rules. A Main cannot push an allow broad enough
# to exempt everyone from inspection (an IPv4 prefix shorter than /8, an IPv6
# prefix shorter than /32, the whole IPv4-mapped range, or a URL allow matching
# every path); such rules are dropped, logged and counted on this node. This
# local key, which is never synced, lets them through.
accept_broad_synced_allow = false

[cluster.crypto]
ca_cert              = "/app/certs/cluster-ca.pem"
ca_key               = ""             # path to CA key (main only); empty = no CA key
node_cert            = "/app/certs/node.pem"
node_key             = "/app/certs/node.key"
auto_generate        = true           # generate certs in-memory on startup
ca_validity_days     = 3650           # 10 years
node_validity_days   = 365            # 1 year
renewal_before_days  = 7              # auto-renew node cert 7 days before expiry
# ca_passphrase is used to encrypt the CA key when replicating to workers
# for failover. Leave empty to disable CA key replication.
ca_passphrase        = ""

[cluster.sync]
rules_interval_secs        = 10     # periodic rule version check
config_interval_secs       = 30
events_batch_size          = 100    # flush event batch at this count
events_flush_interval_secs = 5      # flush even if batch not full
stats_interval_secs        = 10
events_queue_size          = 10000  # drop oldest if worker falls behind
policy_pull_interval_ms    = 5000   # worker pull + acknowledgement of policy generations (min 200)

[cluster.election]
timeout_min_ms        = 150   # random election timeout (ms)
timeout_max_ms        = 300
heartbeat_interval_ms = 50    # main → workers heartbeat interval
phi_suspect           = 8.0   # phi-accrual: suspect threshold
phi_dead              = 12.0  # phi-accrual: dead threshold → trigger election

[cluster.health]
check_interval_secs   = 5
max_missed_heartbeats = 3
```

### Topology and failover

Failover needs every member to reach every other member, so the shipped
`configs/cluster-node-{a,b,c}.toml` form a **full pinned mesh**: each node lists
the two others as `node_id@host:port` seeds.

* A star (workers dial only the Main) still works for normal operation, but it
  cannot fail over. At startup a node logs a WARN for every declared member it
  has no pinned seed for ("failover needs a link to every member").
* The Main answers every heartbeat with its own, so a worker can tell when the
  Main goes away even when nothing dials the worker.
* A node elects a new Main only when it cannot hear a live, verified Main, and
  never during the first seconds after it starts (the startup hold, 5 s at
  default timings). A node that hears the Main does not vote for anybody else.
* Which node is Main is decided from proofs, not from what a node says about
  itself: the configured Main presents a proof signed with the cluster CA key,
  and an elected Main presents the signed votes it won. A configured Main
  therefore needs its CA key (`ca_key`) to be accepted by joining nodes.
* Configure exactly one node with `role = "main"`. When `main_eligible` is set,
  that node must be on it, or it refuses to start.
* **Restarting the configured Main makes it the Main again**, provided its
  clock was never more than 5 minutes ahead. At every start it opens a new
  cluster epoch, dated by its clock, which outranks the epoch of a Main elected
  while it was away; every node follows it within a few seconds and pulls a
  full rule snapshot. A partition that heals without a restart keeps the
  elected Main.
* **Keep the cluster clocks within 5 minutes of each other (NTP), and alert
  on the WARN that names the clocks.** A node refuses an epoch dated more than
  5 minutes ahead of its own clock and logs that WARN ("Refusing a cluster
  Main claim" ... "ahead of this node's clock"). A clock that is off by more
  has these effects:
  * **A node whose clock lags** refuses the configured Main's new epoch and,
    until its clock is within 5 minutes of the epoch's date, behaves like a
    node without an epoch: it can vote for and follow a Main elected without
    an epoch, including one a compromised member wins (residual R2' in
    `docs/cluster-security-defaults.md`). It does not simply stop following.
  * **A configured Main whose clock runs ahead:** nodes that already follow it
    keep following it by identity, in its previous epoch. Nodes that start
    after it refuse it and may elect a Main without an epoch among themselves.
    The configured Main then stays Main of itself next to that elected Main,
    and admin writes made on it do not reach the nodes that follow the other
    one. This lasts for as long as its epoch is dated more than 5 minutes
    ahead of the other nodes' clocks (they then adopt it from its next
    heartbeat and the elected Main steps down), or until the configured Main
    restarts with a correct clock. Fixing its clock alone does not end it:
    fix the clock, then restart the configured Main.
  * **Every clock ahead together** (for example one wrong NTP source) is not
    caught, because the bound compares each node's own clock: after fixing the
    clocks, restart the configured Main once real time has passed the latest
    time its clock showed at a start while the clocks were ahead (a restart
    before that time does not help), or rotate the cluster CA.
* With the configured Main down, restarting the elected Main of a three-member
  cluster leaves the cluster without a Main until the configured Main returns
  (the restarted node lost the cluster epoch the other member kept, and they
  never vote for each other). The data plane keeps its last rules. Start the
  configured Main to recover, or restart all remaining members together (they
  then elect without an epoch). Persisted election state, planned for a later
  release, removes this (residual R10 in `docs/cluster-security-defaults.md`).
* A restarted worker waits up to 10 s (at default timings) to hear the current
  Main before it follows an elected one.
* In a star, a worker notices that the Main restarted only when its old link
  times out (QUIC idle timeout, 30 s) and it dials again.

### Key-file permissions

The node key (`crypto.node_key`) and, when configured, the CA key
(`crypto.ca_key`) must not be readable or writable by group or others. A node
refuses to start otherwise, and the error names the fix:

```
cluster key file '/certs/node-b.key' is accessible to group or others (mode 644); refusing to start. Run `chmod 600 /certs/node-b.key` (or 400).
```

Symlinks are followed, so a Kubernetes secret mount is judged by its target;
set `defaultMode: 0400` on the secret volume.

### Upgrading to this release

This release changes the cluster protocol (`prx-cluster/2`; `prx-cluster/1`
peers are still accepted). Upgrade with a **whole-cluster restart, Main first**:
stop all nodes, start the Main, then the workers. Introduce the pinned seed
syntax and `main_eligible` only on nodes already running this release: an older
binary cannot parse `node_id@host:port` and skips the seed.

Votes are signed in a new format, so election certificates from earlier
versions are not accepted (no CA rotation is needed for that). A cluster with
nodes on both versions keeps following its Main, but **cannot fail over** until
every node runs this release.

---

## Certificate Management

### Generating certificates for a new cluster

Use the built-in `cert-init` command:

```bash
# Generate CA + 3 node certs
prx-waf cluster cert-init \
    --nodes node-a,node-b,node-c \
    --output-dir /opt/prx-waf/certs \
    --ca-validity-days 3650 \
    --node-validity-days 365
```

All files are created with mode 0600. `cert-init` refuses to run when
`cluster-ca.pem` or `cluster-ca.key` already exists in the output directory,
because a second run would replace the whole PKI and invalidate every node
certificate already issued; pass `--force` to rotate it deliberately.

Files created:
| File | Purpose | Distribute to |
|------|---------|---------------|
| `cluster-ca.pem` | CA certificate | All nodes (read-only) |
| `cluster-ca.key` | CA private key | Main node only (keep secret) |
| `node-a.pem` | Node A certificate | Node A only |
| `node-a.key` | Node A private key | Node A only |
| `node-b.pem` | Node B certificate | Node B only |
| `node-b.key` | Node B private key | Node B only |

### Adding a new node to an existing cluster

```bash
# 1. Generate a certificate for the new node using the existing CA
#    (must be done on a machine that has access to cluster-ca.key)
prx-waf cluster cert-init \
    --nodes node-d \
    --output-dir /tmp/node-d-certs \
    --node-validity-days 365

# 2. Copy cluster-ca.pem and node-d.{pem,key} to the new node. Use a directory
#    other than the one holding the live CA, or pass --force only if you mean to
#    replace it: cert-init refuses to overwrite an existing CA.

# 3. Configure the new node:
#    [cluster]
#    role = "worker"
#    seeds = ["<id>@<host>:16851", ...]   # every other member, pinned
#    (and add the new node to `members` and to the seeds of every other node)
#    [cluster.crypto]
#    ca_cert = "/path/to/cluster-ca.pem"
#    node_cert = "/path/to/node-d.pem"
#    node_key = "/path/to/node-d.key"
#    auto_generate = false
```

---

## Network & Port Reference

| Port | Protocol | Purpose |
|------|----------|---------|
| 80 | TCP | HTTP proxy |
| 443 | TCP | HTTPS proxy |
| 9527 | TCP | Management API + Admin UI |
| **16851** | **UDP** | **QUIC cluster communication (inter-node only)** |

The cluster port (16851) should only be reachable between cluster nodes. Use a
firewall or private network to prevent external access.

---

## Troubleshooting

### Nodes cannot connect to each other

1. **Verify network reachability:** Each node must reach others on port 16851 UDP.
2. **Check seeds configuration:** Workers need at least one seed pointing to the main;
   failover needs a pinned seed for every other member. A WARN "Pinned cluster seed
   answered with another identity" means the address of a pinned seed reaches a
   different node: fix the address. A WARN "Cannot resolve cluster seed" names a
   seed that the node's resolver does not know (yet): the node keeps trying and
   logs "Cluster seed resolves now" when it succeeds.
3. **Verify certificates:** All nodes must use certificates signed by the same CA.
   - `auto_generate = false` must point to cert files from `cert-init`
   - CA cert must be the same `cluster-ca.pem` across all nodes
4. **Check logs:** `RUST_LOG=debug` for verbose cluster transport logs.

```bash
# Check QUIC port reachability
nc -u <node-a-ip> 16851

# View cluster logs
podman-compose -f docker-compose.cluster.yml logs node-a
```

### Election not completing

- No node stands while it still hears a live Main, or during its startup hold
  (and, for a node that has not yet heard the configured Main, its 10 s
  discovery window).
- Nodes on different versions cannot elect each other: finish the upgrade.
- Members in different cluster epochs do not vote for each other. With the
  configured Main down, a member that restarted has none: start the configured
  Main (see "Topology and failover").
- A WARN "Refusing a cluster Main claim" that names the clock means a node's
  clock is more than 5 minutes off: fix NTP on the cluster nodes, then restart
  the configured Main if its clock was the one ahead (fixing the clock alone
  does not end the refusal; see "Topology and failover").
- A member listed outside `main_eligible` never stands, and a result naming it
  is refused.
- A failover needs links between the surviving members (see "Topology and
  failover").
- Default election timeout: 150-300ms. If heartbeats are delayed (high latency
  WAN), increase `timeout_min_ms` and `timeout_max_ms`.
- The phi-accrual detector adapts automatically to network jitter.
- Split-brain is prevented: a node needs `N/2 + 1` votes (majority) to win.

```toml
# For WAN deployments (50ms+ RTT):
[cluster.election]
timeout_min_ms        = 1000
timeout_max_ms        = 2000
heartbeat_interval_ms = 200
phi_dead              = 8.0    # lower threshold for faster detection
```

### Rule sync is slow or not working

- Workers pull every `policy_pull_interval_ms` (default 5 s) and also on
  connect; a change on the Main reaches each worker within one pull.
- Reduce `policy_pull_interval_ms` for faster convergence at the cost of more
  traffic (floor 200 ms).
- `prx-waf cluster status --token <JWT>` on the Main names every node and kind
  that is behind (see "Policy versions and acknowledgement").
- Check that node-b/node-c can reach node-a on port 16851.

### Worker shows "stale" rules after reconnection

A worker that reconnects, a new worker, and a worker that followed an earlier
Main all receive a full snapshot on their next pull: the Main answers a full
snapshot whenever the worker's acknowledged session is not its own. This is
expected behavior; the sync completes within `policy_pull_interval_ms`.

### High memory usage on workers

Workers maintain an in-memory rule cache. With 10,000+ rules, this can be
significant. Reduce the rule set or increase node memory.

> **v1 Limitation:** WASM plugins are not synced to worker nodes. Workers run the
> WAF engine without plugin support. This will be addressed in v2.

---

## Architecture Notes

### Raft-lite Election

Sylvode WAF uses a simplified Raft election (no log replication — rules sync handles
consistency separately):

1. Workers run an election timer (random 150-300ms)
2. A node that hears no live, verified Main (and is past its startup hold, and
   main-eligible) first asks for **pre-votes**, which change nothing anywhere
3. With a majority of pre-votes it becomes Candidate: it increments the term,
   votes for itself and requests signed votes from its peers
4. A voter grants only if it is not Main, hears no live Main, is past its
   startup hold, and the candidate is an eligible member in the voter's
   cluster epoch whose log is not behind
5. Needs majority votes (`N/2 + 1`) to win; the winner broadcasts
   `ElectionResult` with the signed votes, and every node recounts them
6. Every Main attaches its proof to a heartbeat every 5 s on every link, so a
   node that missed the result (or a deposed Main back from a partition)
   catches up
7. Split vote → random backoff, retry next term

### Failure Detection

Phi-accrual failure detector (Cassandra-style):
- Tracks heartbeat inter-arrival times per peer
- Computes `φ = −log₁₀(P(t > now − last_heartbeat))`
- `φ > 8.0` → suspect failure
- `φ > 12.0` → declare dead → trigger election

This adapts automatically to network jitter — no fixed timeout needed.

### Rule Sync Protocol

```
Worker: RuleSyncRequest { current_version: 42 }

Worker: RuleSyncRequest { current_version: 42,
                          policy: { session, generations, digests } }   # acknowledgement

Main logic:
  record the acknowledgement for this node (identity from its mTLS certificate)
  if the worker's session is not the Main's → full snapshot
  else if registry.version == 42 → no-op response
  else if changelog covers [42..current] → incremental delta
  else (worker too far behind) → full snapshot (lz4-compressed JSON)
  every answer carries policy: { session, generations }
```

Incremental sync is bounded by a 500-entry ring buffer on the main node. The
`policy` fields are optional on the wire: a node of an earlier release ignores
them and keeps syncing as before (its acknowledgements then show as unknown).

### Policy sync coverage

Every policy kind the admin API writes, and how it reaches the other nodes.
"Synced" kinds are published by the Main into the replicated registry and
applied by every worker the same way an admin write applies them on the Main,
in both layouts: workers that share the Main's database and workers with a
database of their own.

| Policy kind (`kind` in the API) | Admin API | Sync | Applied on a worker through |
|---|---|---|---|
| Custom rules (`custom_rules`) | `/api/custom-rules` | Synced, rollback | the engine's synced rule store |
| IP allow/block lists (`ip_lists`) | `/api/allow-ips`, `/api/block-ips` | Synced | the engine's synced rule store (breadth guard: `accept_broad_synced_allow`) |
| URL allow/block lists (`url_lists`) | `/api/allow-urls`, `/api/block-urls` | Synced | the engine's synced rule store |
| Sensitive-data patterns (`sensitive_patterns`) | `/api/sensitive-patterns` | Synced | the engine's synced rule store |
| Lane 2 semantic config (`semantic_config`) | config file `[content_security]` | Synced from the Main's config file | the engine's semantic config |
| Sites and backend pools (`sites`) | `/api/hosts`, `/api/lb-backends` | Synced | the site runtime (route + pool), as a database site |
| Rule overrides (`rule_overrides`) | `/api/rules/overrides` | Synced, rollback | the OWASP rule override set |
| Bot patterns (`bot_patterns`) | `/api/bot-patterns` | Synced | the bot check's user patterns |
| TLS certificates (`certificates`) | `/api/certificates`, ACME | Synced (republished every 60 s for ACME renewals) | the TLS certificate index, source `cluster:<id>` |
| CRS rule pack (`rule_pack`) | `/api/rule-packs` | Synced from the Main's pack store (pack in force and canary, files included) | the worker's own pack store, after it verifies the signature with its own `trusted_keys` |
| Staged semantic policy (`semantic_policy`) | `/api/semantic-policy` | Synced (the version in force; its history stays in the Main's database) | the engine's staged semantic policy |
| API contract policy (`api_policy`) | `/api/api-security` | Synced (each site's version in force with its OpenAPI document; history and inventory stay in the Main's database) | the engine's API contract runtime |
| Hotlink protection | `/api/hotlink-config` | Not synced | each node reads its database at start |
| CrowdSec settings, notifications, plugins, tunnels, users, cache flushes | various | Not synced (node-local) | — |

Notes:

- **Sites.** A synced site is installed on the worker exactly as a database
  site written through its own admin API: the precedence between config-file
  and database sites (README, "Backend pools") applies against the worker's
  own config file, and a site the worker cannot serve because of that rule is
  logged and skipped. A site deleted on the Main is taken off the worker.
  Restarting workers after a site change is no longer needed.
- **Certificates.** Only active rows with both a certificate and a key are
  published. The private key travels only inside the cluster channel, which is
  QUIC with mutual TLS against the cluster CA (every peer proves the node
  certificate it is pinned to); keys are never logged, and the payload type
  redacts the key in debug output. A worker serves a synced certificate next
  to its own sources; a certificate deleted on the Main stops being served.
- **Semantic config.** It has no database row, so the Main's own config file
  is its source, and only when that file has a `[content_security]` section. A
  Main without the section publishes nothing for it: it never pushes the
  built-in default (lane off) over a worker's own posture, and after a
  failover the previous Main's replicated config stays in force.
- **Rate-limit policies** (`hosts.rate_limit_json`, B06) are part of a site
  and travel with it. Their counters stay per node: there is no cluster-wide
  quota (`docs/rate-limits.md`, "Clusters").
- **Challenge settings** (`hosts.challenge_json`, B07) are part of a site and
  travel with it. The secret clearance cookies are signed with does **not**
  travel over the cluster channel: every node reads it from
  `PRXWAF_CHALLENGE_SECRET` at start, so set the same value on every node
  (`docs/challenge.md`, "Secret"). A node without it signs with a random
  secret, and a clearance earned on it is refused by every other node.
- **CRS rule packs** (B03). The Main publishes the pack in force and the
  canary with every file of each. A worker installs one only after verifying
  the signature against its **own** `[rule_packs] trusted_keys` and every
  file hash, and only when the files hash to the digest the Main announced; a
  refused pack is logged at ERROR and the worker keeps what it runs. A worker
  without `[rule_packs] store_dir` keeps its own pack and logs a WARN once.
  Set the same `trusted_keys` on every node (`docs/rule-packs.md`, "Clusters").
- **Staged semantic policy** (B05). The Main publishes the version in force
  of `semantic_policy_versions` (version number and entries); a worker
  compiles it and applies it to its request path, and refuses (logs and
  keeps its own) a version that names a family it does not know. Labels and
  the hit list stay in each node's database; previews, stages and rollbacks
  are made on the Main.
- **API contract policies** (C02). The Main publishes, per site, the
  version in force of `api_policy_versions` with the document it names; a
  worker compiles the document and applies the route modes to its request
  path. A document that does not compile on the worker is logged and the
  worker keeps the policy it runs. The endpoint inventory is counted and
  stored on each node; imports, mode changes and rollbacks are made on the
  Main.
- **Shared database.** A worker loads the custom rules, IP/URL lists and
  sensitive patterns of its own database at start and enforces them until
  its first sync from the Main arrives, so it is protected when it starts
  before the Main is reachable. From the first sync on it enforces only the
  synced copy of those kinds: the copy loaded at start is not re-read, and on
  a worker sharing the Main's database it would still hold rows the Main has
  deleted or rolled back since. A worker with a database of its own likewise
  enforces what the Main publishes, not rows only its own database holds. The
  threat-feed IP blocklist is not cluster policy and stays in force on every
  node.

### Policy versions and acknowledgement

The Main keeps a **generation** per policy kind: a counter that grows by one
for every published change of that kind and never goes back. It is carried
with every sync answer, together with the Main's **session** (a random id per
Main tenure).

Each worker records, per kind, the generation it applied and a SHA-256
**digest** of the policy it holds, and sends both with every pull. The Main
keeps the latest acknowledgement per node and compares it with its own
position:

```bash
# On the Main: every node, every kind, expected vs acknowledged
curl -s http://127.0.0.1:16827/api/cluster/policy -H "Authorization: Bearer $TOKEN" | jq
# The same as a table
PRX_WAF_ADMIN_TOKEN=$TOKEN prx-waf -c configs/node-a.toml cluster status
```

A node is in sync for a kind when it acknowledged the Main's session, the
expected generation and an identical digest; `cluster status` lists every
`kind: acknowledged/expected` pair that is not. `GET /api/cluster/status`
carries the same summary under `policy`.

### Reconnect, catch-up and failover

- A worker that reconnects after missing changes, a new worker, and a worker
  whose session is not the Main's get a **full snapshot** on their next pull;
  a worker that is merely behind within the Main's session gets the
  incremental delta.
- When a node becomes Main (configured at start, or elected with `role =
  "auto"`), it starts a new session and **publishes on election win**:
  - a node that never synced from another Main publishes its database
    policy (every stored kind) plus its semantic config when configured;
  - a node that followed an earlier Main publishes the replicated policy it
    applied, so a worker with its own database keeps the cluster's policy,
    and the new Main keeps enforcing it on its own traffic.
- Generations **continue from the highest generation known** to the new Main
  — issued, applied, or acknowledged by any node — plus one; they never reset
  to zero, so every worker can tell the new policy is newer. The highest
  generation issued per kind is also kept in the database (table
  `policy_generations`, migration `0028`), so a restarted Main, or a node
  sharing the database that is elected Main, is ahead of every worker from its
  first moment, before any worker has reported to it. A worker's own link to a
  restarted Main can take up to the 30 s link timeout to come back, and a
  change made in that window is still newer than what the workers hold.
- Main-eligible nodes should share the database. A promoted Main with a
  database of its own enforces and serves the replicated policy, but its admin
  API lists only its own rows until it is written through.

### Rollback

The Main keeps the previous state of each kind for its last eight changes.
For `custom_rules` and `rule_overrides` these states are also kept in the
database (table `policy_history`, migration `0021`), and every Main reads them
back when its tenure starts, so a rollback still reaches back after the Main
restarts or after a failover to a node that shares the database. One admin
call restores the state before the last change
and publishes it as a new generation, higher than any generation a node holds
(after a restart too), so it converges like any other change: every worker
replaces its copy of the kind, and a rolled-back rule stops matching on every
node. Calling it again goes one more step back.

```bash
curl -s -X POST http://127.0.0.1:16827/api/cluster/policy/custom_rules/rollback \
     -H "Authorization: Bearer $ADMIN_TOKEN"
# {"success":true,"data":{"kind":"custom_rules","restored_generation":4,"generation":7}}
```

Supported kinds are `custom_rules` and `rule_overrides`; the Main's database
is restored in one transaction first and its engine reloaded. Other kinds
answer `422`, a kind with no earlier state kept answers `409`, and the call is
refused on a node that is not the Main. Admin role required.

---

## CLI Reference

```bash
# Show cluster configuration (from config file); with an admin token also the
# live policy view: every node's acknowledged generation and digest per kind
prx-waf cluster status
PRX_WAF_ADMIN_TOKEN=<JWT> prx-waf cluster status     # or --token <JWT>

# List configured seed nodes
prx-waf cluster nodes

# Generate a join token (live cluster — requires running API)
prx-waf cluster token generate --ttl 24h

# Generate certificates for N nodes (offline, no running cluster needed)
prx-waf cluster cert-init \
    --nodes node-a,node-b,node-c \
    --output-dir /certs \
    --ca-validity-days 3650 \
    --node-validity-days 365

# Promote / demote / remove nodes (requires live cluster API)
prx-waf cluster promote <node-id>
prx-waf cluster demote  <node-id>
prx-waf cluster remove  <node-id>
```
