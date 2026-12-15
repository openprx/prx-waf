# Disaster recovery: backup, restore, upgrade, RTO and RPO

This page is what to keep, how to get it back, how long that takes (RTO) and
how much is lost (RPO), and the drills that measure both. Capacity and service
limits are in [capacity.md](capacity.md); Kubernetes upgrade and rollback in
[kubernetes.md](kubernetes.md).

## What a node is made of

| Part | Where | Comes back from |
|---|---|---|
| Configuration: sites, backends, rules, overrides, lists, rate limits, API policies, semantic policy, certificates, users, teams, approvals, cluster policy history, audit log, deletion ledger | PostgreSQL | `prx-waf backup` / `restore`, and for the declarative objects Git (`prx-waf apply`, [declarative-config.md](declarative-config.md)) |
| Events: attack logs, security events, statistics, observations, CrowdSec events, notification log | PostgreSQL | `prx-waf backup --include-events`, or not at all (they age out by retention anyway) |
| Sessions | PostgreSQL | never: a restore signs everybody out |
| Signed rule packs installed at runtime | `[rule_packs] store_dir` | `prx-waf backup` (`files/rule-packs/`) |
| Cluster CA and node certificates and keys | `[cluster.crypto]` paths | `prx-waf backup` (`files/cluster/`), taken on each node that holds them |
| The configuration file, `JWT_SECRET`, `MASTER_KEY`, `DATABASE_URL` | your deployment (Git, secret manager) | your deployment; **never** in a backup |
| The CRS pack shipped with the release, GeoIP databases | the image, `data/` | the image; `prx-waf geoip download` |

## Backup

```bash
prx-waf -c configs/default.toml backup -o /backups/prx-waf-$(date -u +%Y%m%dT%H%M%SZ)
prx-waf -c configs/default.toml backup -o /backups/full-... --include-events
```

- **Consistent and online.** Every table is read in one `REPEATABLE READ,
  READ ONLY` transaction, so the backup is the database at one instant (the
  `snapshot_at` of the manifest: the recovery point) while the WAF keeps
  serving and writing. Nothing is locked.
- **What it writes.** A new directory (mode 0700, files 0600):
  `manifest.json` (format, version and commit of the binary, the schema
  migrations applied to the database, the snapshot instant, and every file
  with its size and SHA-256), `SHA256SUMS` (the same digests, for
  `sha256sum -c`), `db/<table>.jsonl` (one JSON object per row) and, unless
  `--skip-files`, the rule pack store and the cluster files of this node.
- **Why not `pg_dump`.** The release image has no PostgreSQL client; the
  WAF's own role is unprivileged (`deploy/postgres-init`); and a restore has to
  check the backup against the migrations of the binary restoring it. The
  logical export does all three, needs nothing but the binary, and covers a
  table a later migration adds without a change. Where the database is large
  (events kept for months) or an RPO shorter than the backup interval is
  required, use the database's own tools as well: WAL archiving or
  point-in-time recovery of a managed PostgreSQL. A `pg_dump` restore must
  then be followed by the same binary version, since sqlx refuses an older
  binary on a newer schema.
- **A backup is a secret.** It holds TLS private keys (stored in clear in
  `certificates`), the cluster CA key when taken on the Main, password hashes,
  and secrets encrypted with `MASTER_KEY`. Keep it encrypted at rest (an
  encrypted bucket, `age`, `gpg`) and with the access of the database itself.
  The manifest records whether `MASTER_KEY` was set and a one-way check
  value of it, never the key.
- **Schedule it.** A cron entry or systemd timer next to Compose, a
  Kubernetes CronJob with the same image (`prx-waf backup -o /backup/...` on a
  volume, then ship it). Keep several generations and test one with a restore
  drill (below). Exit status is non-zero on any failure.

## Restore

Stop every WAF node that uses the database first, then:

```bash
sha256sum -c SHA256SUMS                      # optional; restore checks it too
prx-waf -c configs/default.toml restore -i /backups/prx-waf-20261215T020000Z --dry-run
prx-waf -c configs/default.toml restore -i /backups/prx-waf-20261215T020000Z
```

What happens, in order, before anything is written:

1. **Verify.** `manifest.json` against `SHA256SUMS`, then every file against
   its size and SHA-256. A changed byte, a missing or unlisted file, or a path
   that could leave the backup directory is refused.
2. **Schema.** The backup's migrations must be this binary's. A newer backup,
   or one whose migration checksums differ (another build), is refused. An
   older backup is refused unless `--allow-migrate`: it is then loaded into an
   empty database at its own schema and migrated to this binary's afterwards,
   exactly as an upgrade would.
3. **Master key.** The manifest records whether `MASTER_KEY` was set and,
   when it was, a check value of it. The restore needs the same state here:
   the same key, or no key on both sides. A different key, a backup made
   with a key restored where none is set, or a backup made without one
   restored where one is set are refused, because the CrowdSec API key and
   the notification channel secrets would not decrypt; `--allow-other-master-key`
   restores anyway (re-enter those secrets afterwards). A manifest from before
   the state was recorded and without a check value cannot be compared: the
   restore says so and goes on.
4. **Target.** An empty database gets the schema created by the migrations.
   A database that already holds tables is refused unless `--replace`, and then
   must be at the backup's exact schema. Files that would replace different
   files on this host also need `--replace`; they are moved aside
   (`<name>.before-restore-<unix time>`), never deleted.

A failed verification (step 1) stops at once. Steps 2 to 4 are all checked
before the restore stops: it prints the plan, then refuses with every
finding listed (for example `needs --replace` and a `MASTER_KEY` mismatch
together). `--dry-run` runs the same checks and prints the same plan and
findings without writing anything; it exits non-zero exactly when the real
restore with the same options would be refused.

Then every table of the backup, and the session table, is emptied and loaded
in **one transaction**, parents before children, sequences moved past the
restored rows; either the whole backup is in the database or nothing changed.
With `--replace` and a backup without events, the target's events stay.
The rule pack store goes to this configuration's `store_dir`, the cluster
files to this configuration's `[cluster.crypto]` paths (so a node restores
its own files; files the configuration has no path for are reported and
skipped).

After a restore: start the nodes, check `/ready`, sign in again (sessions
are gone), and, if configuration is kept in Git, `prx-waf diff -f <dir>` shows
what changed since the backup; `prx-waf apply -f <dir>` puts it back.
Deletions on request (`/api/storage/erase`) made after the backup was taken
are not in the backup's ledger: repeat them from your own records.

## Compose: upgrade and restore

The single-node stack of `docker-compose.yml` (containers `prx-waf` and
`prx-waf-postgres`). Backups go to a host directory mounted into a one-off
container, so they outlive the stack.

### Upgrade

```bash
cd /opt/prx-waf                 # the checkout with docker-compose.yml and .env
mkdir -p -m 0700 backups

# 1. Back up with the running version (online).
docker compose run --rm --no-deps -v "$PWD/backups:/backups" prx-waf \
  prx-waf --config /app/configs/default.toml backup -o /backups/pre-upgrade-$(date -u +%Y%m%dT%H%M%SZ)

# 2. Move to the new version. The server migrates the schema when it starts.
sed -i 's/^PRX_WAF_VERSION=.*/PRX_WAF_VERSION=v0.4.0/' .env   # or export it
docker compose pull prx-waf
docker compose up -d prx-waf

# 3. Check.
until curl -sf http://127.0.0.1:16827/ready; do sleep 2; done
docker compose exec prx-waf prx-waf --version
```

(`podman-compose` takes the same commands.) `run --rm --no-deps` starts a
second container from the service definition, with its environment
(`DATABASE_URL`, `MASTER_KEY`) and network, runs one command and removes it;
the running WAF is untouched.

A version without `prx-waf backup` (0.3.2 and earlier) cannot take the
pre-upgrade backup: take a `pg_dump` from the database container instead
(`docker compose exec -T postgres pg_dump -U prx_waf -Fc prx_waf > pre-upgrade.dump`;
`-T` keeps a terminal from altering the binary output).

### Roll back an upgrade

Without a migration in between, set the previous `PRX_WAF_VERSION` and
`docker compose up -d prx-waf`. Across a migration the older binary refuses the
newer schema, so restore the backup taken before the upgrade, with the older
version's own `prx-waf restore`:

```bash
sed -i 's/^PRX_WAF_VERSION=.*/PRX_WAF_VERSION=v0.4.0/' .env
docker compose stop prx-waf
docker compose run --rm --no-deps -v "$PWD/backups:/backups:ro" prx-waf \
  prx-waf --config /app/configs/default.toml restore -i /backups/pre-upgrade-20261215T020000Z --replace
docker compose up -d prx-waf
```

A version without `prx-waf restore` (0.3.2 and earlier) cannot do this, and
its pre-upgrade backup is the `pg_dump` above. Stop the WAF, replace the
whole schema with the dump, then start the older version. Dropping the
schema first also removes the tables and indexes the newer version added,
which `pg_restore --clean` alone would leave behind. The commands run as the
database's bootstrap superuser (`POSTGRES_USER`, `prx_waf` in the shipped
compose file), and the restored objects keep their owner, `prx_waf_app`:

```bash
sed -i 's/^PRX_WAF_VERSION=.*/PRX_WAF_VERSION=v0.3.2/' .env
docker compose stop prx-waf
docker compose exec -T postgres psql -U prx_waf -d prx_waf -v ON_ERROR_STOP=1 \
  -c 'DROP SCHEMA public CASCADE' -c 'CREATE SCHEMA public AUTHORIZATION prx_waf_app'
docker compose exec -T postgres pg_restore -U prx_waf -d prx_waf --exit-on-error < pre-upgrade.dump
docker compose up -d prx-waf
```

Changes made between the upgrade and the rollback are lost (that is the RPO
of a rollback); re-apply the declarative documents if you keep them.

### Restore after losing the database

```bash
docker compose down                       # keeps the volumes
docker volume rm prx-waf_postgres_data    # only when the data is really gone or damaged
docker compose up -d postgres             # an empty database; deploy/postgres-init creates the roles
docker compose run --rm --no-deps -v "$PWD/backups:/backups:ro" prx-waf \
  prx-waf --config /app/configs/default.toml restore -i /backups/<backup>
docker compose up -d prx-waf
until curl -sf http://127.0.0.1:16827/ready; do sleep 2; done
```

The volume name is `<project>_postgres_data` (`docker volume ls`). Restore
into a database with data only with `--replace`.

## RTO and RPO model

RTO is the time from the failure until the WAF filters traffic again; RPO the
span of writes that are lost. The table is the model; the drills below
measure it on your hardware.

| Failure | Traffic | RTO | RPO |
|---|---|---|---|
| A WAF process dies | the other nodes keep serving; a single node is down until restarted | restart policy + start-to-ready (CRS compile, seconds) | configuration 0 (in the database); detections still queued in memory are lost (at most the queue capacity, see capacity.md) |
| The cluster Main dies | workers keep enforcing the last policy they applied | data plane 0; control plane (writes) = election, seconds (`docs/cluster-guide.md`, "Topology and failover") | configuration 0: nodes share the database, policy generations continue past the highest known |
| The database is unreachable | nodes keep enforcing the configuration they hold; `/ready` answers 503, so an orchestrator or load balancer that follows readiness takes them out; detections beyond the queues are dropped and counted | the database's own recovery | events written while it is away are dropped after the queue fills (counted on `/metrics`) |
| The database is lost | as above | provision an empty database + restore (verify, schema, load: rows / measured rate) + start-to-ready | time since the last backup's `snapshot_at` (backup interval + backup duration); 0 for declarative configuration kept in Git, which `apply` re-creates |
| The site is lost | none | new hosts from the chart or Compose files + the database restore above | as above, plus anything kept only on the lost hosts (cluster CA: back it up from the Main) |

Rules of thumb that follow from it:

- **RPO = backup interval** for everything not in Git. Hourly backups of the
  configuration tables are cheap (they are small; events are optional). Below
  an hour, use the database's point-in-time recovery.
- **RTO is dominated by provisioning**, not by the restore: loading the
  configuration tables takes seconds (see the drill result), start-to-ready is
  the CRS compile. Events make the load proportional to their rows.
- **A cluster removes the single node from the data plane's RTO**, not the
  database: every node depends on it for writes and readiness.

## Drills

`tests/dr/drill.sh` measures both numbers instead of assuming them:

```bash
tests/dr/drill.sh restore     # self-contained: needs podman or docker, curl, python3
ADMIN_PASSWORD=... tests/dr/drill.sh failover   # against a running docker-compose.cluster.yml
```

- **restore** starts a PostgreSQL container, an upstream and prx-waf, creates a
  site through the admin API, takes an online backup, creates a second site,
  then SIGKILLs the process and removes the database container. It starts an
  empty database, restores, starts prx-waf, and checks that the first site is
  back and proxying and the second is gone. It reports RTO (disaster to
  proxying, split into database, restore, start-to-ready) and RPO (disaster
  minus the snapshot instant).
- **failover** SIGKILLs `cluster-node-a` (the Main) of a running Compose
  cluster, probes every worker's proxy and `/ready` every second from inside
  the worker, waits for a worker to report itself Main, holds, starts
  `cluster-node-a` again and waits until it is ready and Main again. It
  reports the data-plane outage, the election time and the recovery time.

Both write `<drill>.json` and `<drill>.md` to `$OUT` and exit non-zero when
the drill failed. Run them after every upgrade of the platform and at least
quarterly, and keep the reports with your change records.

A reference run of the restore drill on a developer laptop (Apple silicon,
PostgreSQL 16 in podman, release build, an almost empty database; the online
backup took 0.4 s):

| | seconds |
|---|--:|
| empty database ready | 1.3 |
| restore (verify, schema, load) | 0.3 |
| start to `/ready` | 0.6 |
| ready to proxying | 0.0 |
| **RTO** | **2.2** |
| RPO (disaster minus snapshot) | 5.5 (the drill writes 5 s after the backup) |

These numbers are the floor; a production database with months of events
restores in proportion to its rows.
