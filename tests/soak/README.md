# Long-run soak (C05)

Does prx-waf hold steady for days of mixed traffic? `run.sh` starts a stack of
its own (PostgreSQL in a container, an upstream, the prx-waf binary with every
Lane 1 check and the OWASP CRS on) and `soak.py` drives it and reports.

```bash
tests/soak/run.sh                        # the acceptance run: 72 h, 50 req/s, 10 % attacks
SHORT=1 tests/soak/run.sh                # 5 minutes: proves the harness works (memory slope as info)
DURATION=24h RATE=200 ATTACK_PERCENT=20 tests/soak/run.sh
PRXWAF_BIN=target/release/prx-waf WORK=/var/tmp/soak tests/soak/run.sh
```

Needs podman or docker, curl, python3 (standard library only) and cargo
(or `PRXWAF_BIN`). Everything it starts is stopped and removed on exit,
including on Ctrl-C, which still writes the report of what was measured.

## What is measured

Every `SAMPLE_SECS` (60, or 10 in short mode), one row of `samples.csv`:

| Column | From |
|---|---|
| `rss_kib`, `fds` | the WAF process (`/proc`, or `ps` and `lsof` on macOS; `exec` into a container) |
| `requests`, `errors`, `rps`, `p50_ms`, `p95_ms`, `p99_ms` | the client, for the interval |
| `queue_fill_max`, `queue_depth_total` | `prxwaf_queue_depth / prxwaf_queue_capacity` (B09) |
| `queue_drops_total` | `prxwaf_budget_events_total{subsystem="queue"}` |
| `storage_write_errors_total`, `storage_rows_written_total` | `prxwaf_storage_write_rows_total` |
| `db_bytes`, `events_per_second` | `GET /api/system/storage/capacity` |

The traffic is a fixed mix: benign pages, listings, searches, assets, JSON
logins and orders, `HEAD`; attacks are SQL injection, XSS, path traversal,
command injection in a form, a scanner user agent and a JNDI lookup in a
header. Each request class is counted by outcome (`ok`, `refused`, `blocked`,
`passed`, `error`).

## Verdict

`report.md` and `summary.json` list each check; the exit status is 0 when none
failed. The second half of the run is judged (the first is warm-up):

| Check | Default rule | Flag |
|---|---|---|
| memory | RSS slope ≤ 1 % of its mean per hour, judged when the second half spans ≥ 1 h (shorter: reported as `info`, never a failure) | `--rss-growth-pct-per-hour`, `--rss-min-hours` |
| file descriptors | spread ≤ 64 | `--fd-spread` |
| transport errors | ≤ 0.1 % of requests | `--error-pct` |
| benign refused | ≤ 0.5 % of benign requests | `--false-positive-pct` |
| attacks blocked | ≥ 95 % of attack requests | `--block-pct` |
| latency p99 | ≤ 250 ms over the run | `--p99-ms` |
| latency drift | last quarter's median interval p99 ≤ 2× the second quarter's | `--p99-drift` |
| queue drops, storage write errors | none during the run | |
| queue backlog | no queue above 80 % | `--queue-fill` |
| database growth | reported; fails only with `--db-max-gib` | `--db-max-gib` |

## Against an existing deployment

`soak.py drive` needs only the endpoints; run it from a host next to the WAF:

```bash
PRX_WAF_ADMIN_USER=admin PRX_WAF_ADMIN_PASSWORD=... \
tests/soak/soak.py drive --proxy http://10.0.0.5:80 --host-header shop.example \
  --admin http://10.0.0.5:9527 --metrics http://10.0.0.5:9127/metrics \
  --container prx-waf --duration 72h --rate 200 --out soak-72h
```

`--container` reads RSS and descriptors through `podman`/`docker exec`
(`--runtime`); `--pid` reads a local process. Without them, or without
`--metrics` or `--admin`, the matching checks are reported as skipped. The
metrics listener is on loopback by default (`[metrics] listen_addr`): run the
driver on the WAF's host, or expose it for the run.
