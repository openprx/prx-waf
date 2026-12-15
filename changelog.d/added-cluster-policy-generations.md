- **Cluster policy generations, acknowledgement, catch-up, failover and
  rollback.** Sites with their backend pools, rule overrides, bot patterns
  and TLS certificates now sync from the cluster Main to every worker, next to
  custom rules, IP/URL lists, sensitive patterns and the Lane 2 config, and are
  applied the way an admin write applies them (sites through the site runtime,
  certificates through the TLS certificate index; private keys only inside the
  mutual-TLS cluster channel, never logged). The Main keeps a generation per
  policy kind; workers acknowledge the generation and a digest of the policy
  they hold, and `GET /api/cluster/policy`, `GET /api/cluster/status` and
  `prx-waf cluster status --token` show every node's expected against
  acknowledged generation and digest. A reconnecting or new worker gets a full
  snapshot, and a newly elected Main continues the generations and publishes
  on election win. Two gaps are closed: with `role = "auto"` an elected Main
  never published the Lane 2 config, and a Main whose config had no
  `[content_security]` section pushed the built-in default (lane off) to its
  workers; it now publishes nothing for it. `POST
  /api/cluster/policy/{kind}/rollback` restores the previous generation of
  custom rules or rule overrides on the Main and distributes it, as a
  generation higher than any a node holds even right after the Main restarts:
  the highest generation issued per kind is kept in the database (migration
  `0028`). Once a worker has synced from the Main it enforces the synced
  custom rules, IP/URL lists and sensitive patterns only, not the copy of its
  own database it loaded at start, so a rule the Main deletes or rolls back
  stops matching on workers that share its database (and a worker with a
  database of its own enforces what the Main publishes). New key
  `[cluster.sync] policy_pull_interval_ms` (default 5000). See
  `docs/cluster-guide.md`, "Policy sync coverage".
