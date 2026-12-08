# Cluster Security Defaults: CA Key Replication & Declared Membership

This is an operator runbook, not an API reference. It covers two `[cluster]`
settings whose *only* effect is on security posture, both of which are easy to
get wrong because getting them wrong doesn't fail loudly — the cluster still
runs, it's just one incident away from a bad day.

| Setting | Safe default | What happens if you flip it the wrong way |
|---|---|---|
| `cluster.replicate_ca_key` | `false` (keep it) | Your cluster CA private key leaves the main node and is held by every worker. |
| `cluster.members` | unset in the shipped default, **but you must set it in production** | Election quorum silently shrinks with every dead/partitioned peer, down to 1 — a partitioned single node can crown itself Main. |
| `cluster.main_eligible` | empty (every declared member may be Main) | See Section 4: list the nodes you would trust as the rule source. |
| `cluster.accept_broad_synced_allow` | `false` (keep it) | Synced allow rules broad enough to exempt everyone from inspection are applied instead of dropped. |

Read both sections before you touch either setting. They interact: a cluster
with no declared `members` is also the cluster where a compromised CA key (from
`replicate_ca_key`) does the most damage, because there's no fixed membership
list constraining who can mint a certificate and be believed.

---

## 1. `replicate_ca_key` — keep this `false`

### What it is

The cluster CA is a single Ed25519 keypair, generated once by the first main
node (`crates/waf-cluster/src/crypto/ca.rs:42`, `CertificateAuthority::generate`).
Its certificate is self-signed with `KeyCertSign` + `CrlSign` + `DigitalSignature`
usages (`crates/waf-cluster/src/crypto/ca.rs:25-29`) — i.e. it is explicitly
allowed to sign other certificates. Every node certificate in the cluster is
signed by this one key (`crates/waf-cluster/src/crypto/node_cert.rs:33-64`,
`NodeCertificate::generate`), and a node's identity in every protocol —
mTLS peer auth, join tokens, election vote grants — is "whatever `node_id` is
in the SAN of a certificate that chains to this CA." Holding the CA private
key means you can:

- Mint a certificate for *any* `node_id`, including one that impersonates an
  existing node or a node that was never provisioned.
- Forge join tokens: `generate_token`/`verify_token` derive their signing key
  directly from the CA key PEM (`crates/waf-cluster/src/crypto/token.rs:65-131`,
  `derive_signing_key` hashes `ca_key_pem`).
- Sign vote grants that the rest of the cluster will accept as genuine,
  because grant verification is "does this chain to the CA and match the
  claimed `node_id`" (`crates/waf-cluster/src/crypto/vote.rs`, consumed by
  `ElectionManager::process_result` in `crates/waf-cluster/src/election/mod.rs:570-664`).

In short: **the CA private key is the root of trust for the entire cluster.**
Anyone who has it can join as any node, win any election, and push rules/config
to every worker as the accepted Main.

By default, only the main node ever has this key in memory: it's either
generated in-process (`crates/waf-cluster/src/lib.rs:124-136`) or loaded from
the file at `cluster.crypto.ca_key` (`crates/waf-cluster/src/lib.rs:146-153`,
"CA key is optional — only the main node has it"). Workers are provisioned with
`ca_key = ""` and never read a CA key file at all
(`docs/cluster-guide.md:136`: "workers do NOT need the CA key").

### What flipping it on does

`cluster.replicate_ca_key` (`crates/waf-common/src/config.rs:1534-1538`,
default `false`) is checked in exactly one place: the main's handler for an
incoming `JoinRequest`
(`crates/waf-cluster/src/transport/server.rs:277-293`). When a worker joins:

```rust
let encrypted_ca_key_b64 = if node_state.config.replicate_ca_key && !ca_passphrase.is_empty() {
    // AES-256-GCM + Argon2id, keyed off cluster.crypto.ca_passphrase
    ...
} else {
    None
};
```

If `replicate_ca_key = true` **and** `cluster.crypto.ca_passphrase` is
non-empty, the main encrypts its CA private key
(`crates/waf-cluster/src/crypto/store.rs:108-128`, `encrypt_blob`, AES-256-GCM
with an Argon2id-derived key and a random salt) and ships the ciphertext to the
joining worker inside the `JoinResponse` (`crates/waf-cluster/src/protocol.rs:112-125`,
`encrypted_ca_key_b64`). The worker stores it in memory
(`crates/waf-cluster/src/transport/client.rs:275-282`,
`node_state.ca_key_encrypted`).

So enabling this setting means: **every worker that joins the cluster receives
a copy of your CA private key**, protected only by AES-GCM and whatever
strength `ca_passphrase` has. The security boundary of your entire cluster PKI
collapses from "one file on one host" to "one shared secret string that must be
configured identically on every node that might ever need to decrypt it."
Compromise any one worker's memory (core dump, debugger attach, swap, a
container escape) plus knowledge of `ca_passphrase` (which — to be useful for
failover — has to be distributed to every node that could become the new main,
i.e. potentially the whole fleet) and the attacker owns the cluster's root of
trust, not just that one node.

`ca_passphrase` itself is not a low bar to protect: `encrypt_blob` refuses
passphrases under 16 characters (`crates/waf-cluster/src/crypto/store.rs:41,
109-111`, `MIN_PASSPHRASE_LEN`), but a 16-character shared secret sitting in
plaintext in every node's TOML/env is still a single string that, if leaked
once, compromises every copy of the encrypted CA key sitting on every worker,
past and future.

### Known implementation gap (verify against the version you run)

As read from the current codebase, the encrypted blob a worker receives is
only ever *written* to `NodeState.ca_key_encrypted`
(`crates/waf-cluster/src/transport/client.rs:279`,
`crates/waf-cluster/src/node.rs:76`). There is no code path in
`promote_to_main()` (`crates/waf-cluster/src/node.rs:192-212`) or anywhere else
in `election/mod.rs` that decrypts `ca_key_encrypted` back into a usable
`ca_key_pem` when a worker actually gets promoted to Main. The comment at
`node.rs:203-204` ("it can be decrypted now using the cluster passphrase from
config — done by the caller when signing certs") describes intent, not
something wired up today.

Practically: as things stand, turning this on pays the full security cost
above and does **not** yet get you the automatic CA-failover it's meant to
enable — a promoted worker still won't be able to sign new node certs or
validate join tokens without the CA key being placed on it some other way
(e.g. manually copying `cluster-ca.key` to whichever node you intend to
promote, ahead of time, same as the non-replicated setup). Re-verify this
against `git blame`/the current source before relying on it — this is exactly
the kind of gap that gets fixed silently between versions.

### When there's a legitimate reason to enable it

Only if all of the following hold:

1. You have a real automatic-failover requirement (main-node loss must recover
   without an operator manually copying `cluster-ca.key` to the new main), and
2. You've confirmed the decrypt-on-promotion path actually exists in the
   version you're running (see gap above), and
3. Every node that could receive the encrypted key is inside the same trust
   boundary you'd put the CA key itself in — a compromised worker becomes
   equivalent to a compromised CA once this is on, so don't run workers in a
   lower-trust tier (e.g. a DMZ, a different security zone, a third party's
   infrastructure) than your main.

### Required companion measures if you do enable it

- Set `cluster.crypto.ca_passphrase` to a long, random, high-entropy secret
  (well above the 16-character floor) generated with a real CSPRNG, not a
  memorable phrase.
- Manage that passphrase like the CA key itself: a secrets manager, not a
  plaintext TOML committed anywhere or an env var dumped in a process listing.
  It must be identical across every node that might need to decrypt the
  replicated blob, which by construction is every node — plan key rotation
  accordingly (rotating it means re-encrypting and re-distributing to the
  whole fleet, not just the main).
- Set `cluster.members` (Section 2) so the pool of nodes able to receive the
  replicated key is fixed and audited, not "whoever presents a valid join
  token."
- Treat every worker's host/container as CA-key-custody infrastructure for
  access-control, logging, and patching purposes — because it now is.
- Monitor `ca_key_replicated = true` in the join-accept log line
  (`crates/waf-cluster/src/transport/server.rs:295-299`) so you have an audit
  trail of exactly which nodes received the key and when.

The shipped `docker-compose.cluster.yml` follows this layout: `cluster-init`
installs `cluster-ca.key` only into node-a's certificate volume, and node-b and
node-c each receive only the CA certificate and their own key pair, so one
compromised worker container cannot read the CA key or another node's key. The
CA passphrase and `PRXWAF_CLUSTER_REPLICATE_CA_KEY` are likewise given to node-a
only.

If you don't have a hard failover requirement: leave `replicate_ca_key =
false` (the default) and keep `cluster-ca.key` on the main node's disk only,
backed up out-of-band, restored manually on planned main promotion. That is
the only configuration in which a single compromised node cannot compromise
the whole cluster's PKI.

---

## 2. `cluster.members` — declare it explicitly in production

### What happens if you leave it unset

`cluster.members` defaults to an empty list
(`crates/waf-common/src/config.rs:1569`, `members: Vec::new()`) — this is the
default shipped in `configs/default.toml` and it is **not** safe for a
production multi-node deployment. Two things degrade when it's empty:

**a. Quorum size floats with the live peer view.**

`NodeState::quorum_total()` is what every election counts votes against:

```rust
// crates/waf-cluster/src/node.rs:256-268
pub async fn quorum_total(&self) -> usize {
    if self.config.members.is_empty() {
        self.total_nodes().await   // peers.len() + 1 — shrinks as peers are evicted
    } else {
        self.config.members.len()  // fixed, doesn't shrink
    }
}
```

Peers are evicted from the live view by the phi-accrual failure detector on a
background loop (`crates/waf-cluster/src/health/mod.rs:86-124`,
`run_peer_eviction`, ticking every `heartbeat_interval_ms * 3`,
`crates/waf-cluster/src/lib.rs:240`). Every eviction shrinks `total_nodes()`,
and — with `members` empty — shrinks the quorum denominator right along with
it.

Follow that to its conclusion: a node that gets partitioned away from the rest
of the cluster will, after enough missed heartbeats, evict every peer it can no
longer reach. Its own `total_nodes()` then reads back as `1`. The election loop
treats a total of `1` as a legitimate single-node cluster and self-promotes to
Main **without an election** when `members` is empty or is a 1-element list
containing only itself:

```rust
// crates/waf-cluster/src/election/mod.rs:703-716
if total_nodes <= 1 {
    let members = &node_state.config.members;
    let sole_declared_member =
        members.is_empty() || (members.len() == 1 && members.contains(&node_state.node_id));
    if sole_declared_member {
        info!(..., "Single-node cluster — claiming Main role without election");
        node_state.promote_to_main().await;
    } else {
        warn!(..., "Declared cluster membership does not permit single-node self-promotion; backing off");
        node_state.demote_to_worker().await;
    }
    continue;
}
```

With `members` empty, this code has no way to distinguish "this really is a
one-node deployment" from "this is one surviving node of a five-node cluster
that just got network-partitioned from the other four." Both look identical:
`total_nodes() == 1` and `members.is_empty()`. The partitioned node crowns
itself Main, and if the other side of the partition still has a working
quorum, you now have two Mains simultaneously accepting writes and pushing
rule/config updates — split-brain.

This is the exact failure mode M-16 was written to close
(`crates/waf-cluster/src/election/mod.rs:26-27, 94-96`, doc comments
explicitly calling out that quorum is measured against declared `members`
"so a partitioned minority cannot shrink the denominator to suit itself") —
but that protection only engages when you actually set `members`. Leaving it
at the shipped default reopens the exact hole the fix targeted.

**b. Any authenticated node counts as a voter.**

With `members` unset, `is_declared_member()` returns `true` for anyone
(`crates/waf-cluster/src/election/mod.rs:274-276`,
`members.is_empty() || members.contains(node_id)`), so the recount in
`process_result` accepts a grant from *any* node holding a cert that chains to
your cluster CA (`crates/waf-cluster/src/election/mod.rs:609-617`), not just
nodes you actually provisioned. That's a smaller risk than (a) on its own, but
it compounds with anything that lets an unexpected node obtain a valid cluster
certificate (e.g. a leaked or over-broad join token).

### The correct way to declare it

Set `cluster.members` to the exact, fixed list of `node_id`s that make up the
cluster, on **every** node, identically:

```toml
[cluster]
enabled = true
node_id = "node-a"
role    = "auto"
members = ["node-a", "node-b", "node-c"]
```

This must be the full membership you intend to run with — not just the seeds,
not just "the nodes I've deployed so far." `quorum_total()` uses
`members.len()` directly as the fixed denominator
(`crates/waf-cluster/src/node.rs:262-267`), so:

- Adding a node later means updating `members` on every existing node (a
  config change + restart/reload), not just starting the new node and pointing
  it at a seed.
- The list must match on every node. There's no cross-node reconciliation of
  `members` — each node computes quorum against its own configured list.
- `PRXWAF_CLUSTER_MEMBERS` (comma-separated node ids,
  `crates/waf-common/src/config.rs:1230, 1271-1273`) can supply/override this
  via environment instead of TOML if that fits your deployment tooling better —
  same requirement: identical list, every node.

Also set a `join_token` (`cluster.join_token` /
`PRXWAF_CLUSTER_JOIN_TOKEN`) so that, on top of the fixed membership check,
joining nodes must present a token the main validates against the CA key
before being registered as a peer at all
(`crates/waf-cluster/src/transport/server.rs:254-273`).

### Why this matters more than it looks

Nothing about a misconfigured (empty) `members` list produces an error, a
warning at startup, or a degraded-mode banner in the Admin UI. The cluster
works completely normally under normal conditions — normal joins, normal
elections, normal rule sync. The gap only manifests during the one event
clustering exists to survive: a network partition or a main-node failure,
which is precisely when you cannot afford a surprise. Test for it before you
need it (see Section 3).

---

## 3. Verifying you configured this correctly

### Confirm `replicate_ca_key` is off (or deliberately on)

```bash
# Print the effective config; look for [cluster] block
prx-waf cluster status
```

There's no `replicate_ca_key` field surfaced by `cluster status` today, so
verify directly against your deployed config file / environment:

```bash
grep -A2 '\[cluster\]' /path/to/your/config.toml | grep replicate_ca_key
echo "$PRXWAF_CLUSTER_REPLICATE_CA_KEY"
```

If you've deliberately enabled it, confirm the audit trail: main-side logs
should show `ca_key_replicated=true` on the join-accept line for each node you
expect to hold a copy, and `ca_key_replicated=false` for any node that
shouldn't (e.g. a lower-trust worker you scoped out — though per Section 1
you should not be mixing trust tiers here at all).

### Confirm `members` is set and matches across nodes

```bash
# On each node:
prx-waf cluster status   # shows Node ID, Role, Seeds — cross-check against your declared members list
```

Since `cluster status` does not currently print `members` directly, diff the
configured value across nodes instead:

```bash
for host in node-a node-b node-c; do
  echo "== $host =="
  ssh "$host" "grep -A1 members /etc/prx-waf/config.toml"
done
```

All three must print the identical list (same node ids, any order).

### Prove quorum actually holds under partition (the test that matters)

Configuration review only tells you the setting is *present*; it doesn't tell
you the cluster actually survives a partition the way you think it does. Run
a real partition drill in a staging cluster with production-shaped `members`:

1. Bring up a 3+ node cluster with `members` declared identically on all
   nodes.
2. Confirm one Main is elected (`prx-waf cluster status` / Admin UI cluster
   page).
3. Firewall off (not just stop the process on) a minority of nodes — e.g. `iptables`
   drop on UDP 16851 to/from one node in a 3-node cluster — so it can no
   longer reach the majority side, but keep the process running so it still
   evicts its now-unreachable peers.
4. Watch the isolated node. With `members` correctly declared, its term does
   not change (its pre-votes cannot reach a majority, so it never becomes a
   candidate) and it never logs `"Single-node cluster — claiming Main role
   without election"`. That line means quorum is not actually fixed and you
   have a split-brain risk in production.
5. Heal the partition and confirm the isolated node rejoins as Worker and
   resyncs rules rather than fighting for Main.

If step 4 shows the isolated node claiming Main, your `members` list is either
missing, inconsistent across nodes, or effectively empty on that node — fix
the config before going to production, not after the first real partition.

---

## 4. Election and Main hardening

These protections are on by default. This section says what they do, what
they need from your configuration, and what to watch.

### Who can become Main

* A node follows a Main only on a **proof**: the configured Main's genesis proof
  (signed with the cluster CA key at startup, so the configured Main needs
  `crypto.ca_key`), or the signed votes an elected Main won. A node's own claim,
  in a heartbeat or in a join answer, carries no authority.
* A node that hears a live Main, or that is the Main, grants no vote, not even
  to that Main, and no node grants or stands during its startup hold (5 s at
  default timings).
* `cluster.main_eligible` narrows who may stand and be followed as Main. Every
  entry must be in `members`, and a node with `role = "main"` must be on a
  non-empty list (startup fails otherwise). Keep internet-facing or
  lower-trust nodes off the list: they still enforce rules, but never become
  the rule source.
* Configure **exactly one** node with `role = "main"`. Two configured Mains that
  both hold the CA key take the cluster from each other at every restart.

### Cluster epochs and restarts

Election state lives in memory, so a restart puts a node back at term 0. To
keep an election certificate from an earlier run of the cluster from taking it
over after a restart, every vote and every Main proof is bound to a *cluster
epoch*:

* The configured Main opens a new epoch at every start, signed with the cluster
  CA key, and announces it on its heartbeats. Votes are signed over the epoch,
  and a node never follows a proof from an older epoch than its own.
* **Restarting the configured Main makes it the Main again**, even if another
  node was elected while it was away: its new epoch outranks the old one. This
  holds only if its clock was never more than 5 minutes ahead (see the next
  point). A partition that heals without a restart keeps the elected Main.
* **Cluster clocks must agree within 5 minutes (use NTP), and alert on the
  WARN that names the clocks.** An epoch is dated by the configured Main's
  clock, so one start with its clock far ahead would open an epoch that
  outranks every later restart. Every node therefore refuses an epoch dated
  more than 5 minutes ahead of its own clock, logged at WARN ("... ahead of
  this node's clock ...; synchronise the cluster clocks (NTP)") and counted as
  `election_result_rejected`. A clock that is off by more has these effects:
  * A node whose clock lags refuses the configured Main's new epoch and, until
    its clock is within 5 minutes of the epoch's date, is a node without an
    epoch (R2'): it can grant and follow an election without an epoch, so a
    compromised eligible member can become its Main. It does not fail closed.
  * A configured Main whose clock runs ahead keeps the nodes that already
    follow it (they follow it by identity, in its previous epoch). Nodes that
    start after it refuse it and may elect a Main without an epoch, so the
    configured Main stays Main of itself next to an elected Main, and admin
    writes made on it reach no node that follows the other. This lasts for as
    long as its epoch is dated more than 5 minutes ahead of the other nodes'
    clocks, after which they adopt it from its next heartbeat, or until it
    restarts with a correct clock. Fixing its clock alone does not end it:
    fix the clock, then restart the configured Main.
  * The bound compares each node's own clock, so it does not catch a cluster
    whose clocks were all ahead together (for example one wrong NTP source).
    After fixing the clocks, restart the configured Main once real time has
    passed the latest time its clock showed at a start while the clocks were
    ahead (a restart before that time does not help), or rotate the cluster
    CA.
  * A start whose clock ran ahead by less than 5 minutes is accepted. If a
    member is elected in that epoch, a restart of the configured Main before
    real time passes the epoch's date does not reclaim, and nothing reclaims
    when the date passes; the first restart after that date does.
* A node that starts without an epoch waits up to `startup hold + 5 s` (10 s
  at default timings) to hear the current Main before it follows any elected
  Main; a configured Main's genesis proof is followed at once.
* Start the configured Main first after a whole-cluster restart.
* Epochs need a configured Main that holds an Ed25519 cluster CA key, as in
  the shipped configs. A cluster without one (every node `auto`, or a Main
  without the CA key) runs without epochs and logs a WARN when it elects;
  see the residual risks below.
* Epochs do **not** separate clusters that share a CA. Never reuse a cluster
  CA for a second cluster: a member of one would be a valid member of the
  other.

### Seeds

Pin every seed as `node_id@host:port`. A pinned link that authenticates as any
other node is closed (WARN "Pinned cluster seed answered with another
identity"), so a wrong DNS answer or a hijacked address cannot put a different
member on that link. A pinned id outside `members` fails startup. For failover,
pin every other member on every node (the shipped configs do).

### Synced allow rules

A worker drops a synced allow rule that on its own exempts everyone from
inspection: an IP allow shorter than /8 (IPv4) or /32 (IPv6), the IPv4-mapped
range as a whole, and a URL allow that matches every path. Each one is logged
at WARN and counted; the rest of the sync applies. Set
`accept_broad_synced_allow = true` only on a node where such a rule is really
intended. The key is local and is never synced.

The guard judges each rule on its own. It does not stop a set of narrower
rules that together cover the address space or every path, nor a synced
custom rule with action `allow`. It is a guard against a mistake, not a
boundary against a hostile Main: a node that legitimately wins an election
keeps full rule authority. Use `main_eligible` to keep lower-trust nodes from
ever becoming the rule source.

### Key files

The node key and the CA key must be owner-only (`chmod 600` or `400`). A node
refuses to start otherwise, with the fix in the error message. The mode is
checked on the open file that is then read. Embedders that call
`run_with_certificates` directly hand over key material in memory, and that
function performs no key-file check: they must apply the same rule to any key
they read from disk.

### CA rotation

Rotating the cluster CA (`cert-init --force`, then re-issuing every node
certificate) is incident response, not a routine upgrade step. Do it when a
member may have been compromised **and** the CA key may have reached it:
`replicate_ca_key` was enabled with a passphrase the members know, or a CA key
file was readable by group or others. A member that holds the CA key can mint
any certificate and any epoch.

### Residual risks

* **R1.** A member that legitimately wins an election while the Main is
  unreachable is the Main, with full rule authority.
* **R2'.** Until election state is persisted, a node that starts without an
  epoch while the configured Main is down, and hears no current Main within
  its discovery window (for example, a whole-cluster restart without the
  configured Main), follows the highest-ranked proof it hears. That can be a
  member's certificate from an earlier epoch, until the configured Main starts
  or a higher proof arrives. A node whose clock lags the configured Main's by
  more than 5 minutes is in the same state while it refuses the Main's epoch
  (see "Cluster epochs and restarts"). Start the configured Main first, keep
  the clocks synchronised, and use `main_eligible`.
* **R8.** The synced-allow guard judges single rules (see above); a hostile
  Main can still push many narrow allows or a custom allow. A local floor for
  synced weakening is planned.
* **R9.** A cluster without a configured Main holding the CA key has no
  epochs, so an election certificate from an earlier run can be replayed after
  a restart until election state is persisted. Configure a Main with the CA
  key, as the shipped configs do.
* **R10.** Until election state is persisted, a node that restarts while the
  configured Main is down comes back without the epoch the other members
  kept, and members in different epochs never vote for each other. In a
  three-member cluster, restarting the elected Main while the configured Main
  is down therefore leaves the cluster without a Main until the configured
  Main returns; the same happens to a node that missed the configured Main's
  last restart. This fails closed (no security impact): the data plane keeps
  its last rules, but rule pushes stop and API writes forwarded to the Main
  fail. Start the configured Main to recover; restarting all remaining members
  together also recovers, but falls back to elections without an epoch (R2').
  Persisted election state closes it.

### What to alert on

All counters are `prxwaf_budget_events_total{subsystem="cluster",limit=...}`
(see `docs/metrics.md`):

| `limit` | Means |
|---|---|
| `vote_denied` | A member asked for a vote while a live Main exists. Repeated growth from one member needs investigating. |
| `election_result_rejected` | A Main claim was refused (unverifiable, conflicting, stale, from an older cluster epoch, dated too far ahead of this node's clock, or from an ineligible member). A refusal that names the clock means the cluster clocks disagree by more than 5 minutes. |
| `join_response_refused` | A join answer arrived unrequested or without a valid proof. |
| `role_claim_ignored` | A member claimed to be Main in its heartbeats without being the verified Main. |
| `synced_allow_refused` | A synced allow rule was dropped by the breadth guard. |
| `main_change`, `role_change` | The verified Main or this node's role changed (also logged at WARN). Outside a planned failover, investigate. |
