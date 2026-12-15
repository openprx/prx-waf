# Capacity and service boundaries

How much one node carries, what grows with traffic, and what the product does
not do. The numbers are measurements, each with where it comes from; size a
deployment with the formulas and the live capacity report of your own
traffic, not with these figures alone.

## Request path

From the runtime harness (`tests/perf/RESULTS.md`, 4 pinned hardware threads
on 2 physical cores, small GET, saturated):

| Posture | Throughput | CPU per request | p50 / p99 at saturation | RSS |
|---|--:|--:|--:|--:|
| proxy only, no detection | 58,078 req/s | 67 µs | 0.85 / 1.40 ms | 63 MiB |
| Lane 1 + OWASP CRS PL1 | about 18,800 req/s | 211 µs | 2.64 / 4.34 ms | 76 MiB |
| shipping default (all layers) | 9,517 req/s | 417 µs | 5.21 / 8.62 ms | 106 MiB |

- **Per core.** About 400–450 µs of CPU per request in the shipping
  posture: plan on roughly 2,000 small requests per second per core, fewer
  for large bodies (a 64 KiB multipart costs about 0.9 ms, a 1 MiB body about
  13 ms of CPU in the full posture). Throughput scales with cores, sublinearly
  (×2.3 for ×3.9 CPU on that host).
- **Latency below saturation** is what the soak measures at a steady rate:
  2.7 ms p50 and 5.1 ms p99 at 50 req/s with every layer on (laptop, see
  "Long-run behaviour" below).
- **Body inspection is bounded** per request (Lane 1: 1 MiB of data, then
  refuse; CRS body budget; Lane 2 work budget), so one request cannot buy
  unbounded CPU: [dos-budget.md](dos-budget.md).

## Memory

- **Baseline**: about 100–150 MiB resident with the shipping rule set.
- **Under attack**: bounded. Every blocked request is written through bounded
  queues (4,096 items each, plus one batch in flight); a full queue drops the
  row and counts it. A 20-minute full-rate SQL-injection flood held RSS flat
  at 121 MiB (+0.05 MiB/min over the second half) while 27 million requests
  were blocked (`tests/perf/RESULTS.md` §8).
- What is dropped is evidence, not enforcement: the drop counter is
  `prxwaf_budget_events_total{subsystem="queue"}`, and the alerts
  `queue_backlog` and `queue_drops` say when it starts ([storage.md](storage.md)).

## Storage

Rows per detection: one event row per refused or logged request (a
`security_events` row for a detection, an `attack_logs` row instead for a
request refused by an IP or URL list), one `semantic_observations` row per
Lane 2 observation, one `audit_log` row per admin change. The write path
drained about 20,000 rows/s
with 3 database connections on the perf host; above the rate your database
sustains, rows are dropped and counted, never queued without bound.

Size the database with the capacity report of your own traffic
(`GET /api/system/storage/capacity`, [storage.md](storage.md#capacity-estimate)):

```
steady size per table ≈ events per second × 86,400 × avg_row_bytes × retention_days
```

`avg_row_bytes` includes indexes and is measured on your rows. As an
illustration only, with 1 KiB per row: 10 blocked requests per second kept
for the default 90 days is 10 × 86,400 × 1 row × 1 KiB × 90 ≈ 78 GiB; 1
blocked request per second is about 8 GiB. Leave room for bloat and WAL on
top, and set `alert_database_size_mb`. The configuration tables are small
next to the event tables and are what `prx-waf backup` copies by default;
events are optional (`--include-events`).

## Long-run behaviour

`tests/soak/run.sh` drives a steady mix of benign and attack traffic and
checks, over the second half of the run, that memory, descriptors, latency
and the storage queues are flat and that nothing is dropped
([tests/soak/README.md](../tests/soak/README.md)). The acceptance run is 72
hours; the 5-minute short mode proves the harness. The memory slope is
judged only when the second half spans at least an hour (`--rss-min-hours`):
over minutes it measures warm-up, so a short run reports it as `info`.
Reference short run
(Apple silicon laptop, release build, PostgreSQL 16 in podman, 50 req/s,
10 % attacks):

| | |
|---|---|
| requests | 15,004 in 5 minutes, 0 transport errors |
| RSS | 135–148 MiB (slope reported as info in a short run) |
| open descriptors | 38–41 |
| latency p50 / p95 / p99 | 2.7 / 4.0 / 5.1 ms |
| attacks blocked / benign refused | 1,492 of 1,492 / 0 of 13,512 |
| queue drops / write errors / max queue fill | 0 / 0 / 0 % |

## Recovery

Backup and restore times scale with the rows backed up; the configuration
alone restores in seconds. The RTO/RPO model and the drills are in
[disaster-recovery.md](disaster-recovery.md).

## Service boundaries

What one deployment is, and is not:

| Boundary | |
|---|---|
| Topology | One node, or one Main with workers sharing one PostgreSQL. The Main is the only write entry and holds the cluster CA key; cluster members are declared in every node's configuration (no autoscaling of workers). Tested with three nodes (`tests/e2e-cluster.sh`). |
| Database | One external PostgreSQL 16, which every node needs for writes and for `/ready`. Its availability (replication, failover, PITR) is the database's, not the WAF's. |
| Rate limits | Counted per node; a client spread over n nodes gets up to n times a limit (`GET /api/system/features`, `cluster_rate_limit_quota`). |
| Kubernetes | A Helm chart for the WAF as a reverse proxy; **no Ingress Controller** (it does not read `Ingress` or `Gateway` objects): [kubernetes.md](kubernetes.md). |
| Configuration as code | Sites, backends, rate limits, API policies, custom rules, rule overrides and the semantic policy ([declarative-config.md](declarative-config.md)); IP and URL lists, certificates, users and notifications through the API and UI. |
| Admin API | 10 MiB request bodies and 100 requests/s per client by default (`[security]`). |
| Not running on traffic | WASM plugins and reverse tunnels (`GET /api/system/features`). |
| Request limits | The size, count and time budgets of [dos-budget.md](dos-budget.md); a request beyond them is refused, not inspected partially. |
