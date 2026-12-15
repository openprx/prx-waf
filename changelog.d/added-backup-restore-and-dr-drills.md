- **Backup and restore, disaster-recovery drills, a long-run soak harness.**
  `prx-waf backup -o <dir>` writes a consistent online snapshot of the
  database (every configuration table read in one `REPEATABLE READ`
  transaction; events with `--include-events`; sessions never), the signed
  rule pack store and the node's cluster certificates, with a manifest and
  `SHA256SUMS`. `prx-waf restore -i <dir>` verifies every digest first,
  refuses a schema that is not the binary's (an older one only with
  `--allow-migrate`, migrated after the load), a different `MASTER_KEY` or a
  key on one side only (the manifest records whether one was set) and
  a non-empty target without `--replace` (all findings listed together;
  `--dry-run` prints the plan and the same findings and exits non-zero when
  the restore would be refused), then loads every table in one
  transaction. `tests/dr/drill.sh restore|failover` measures RTO and RPO;
  `tests/soak/run.sh` drives mixed benign and attack traffic for 72 hours (5
  minutes with `SHORT=1`) and checks memory, descriptors, latency, storage
  queues and database growth. New `docs/disaster-recovery.md` (Compose
  upgrade, rollback and restore; the RTO/RPO model) and `docs/capacity.md`.
