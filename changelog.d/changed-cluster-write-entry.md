- **In a cluster, the main node is the only management write entry.** A
  management write on a worker used to change that worker alone: it was
  stored in the worker's database and applied there, never sent to the other
  nodes, and replaced by the next sync from the main. Every write route of the
  admin API (`POST`, `PUT`, `DELETE`, the account two-factor routes included)
  now answers `409 {"code": "cluster_not_main"}` on a node that is not the
  main, naming the main node and its cluster address when known, after the
  administrator check and before anything is stored. Requests are not
  forwarded (no forwarding path exists). Reads, sign-in, the custom-rule dry
  run, response-cache flushes and the CrowdSec connectivity test still work
  on a worker. Standalone nodes and the main are unchanged. The `cluster`
  CLI hints now name the real routes (`POST /api/cluster/token` with
  `ttl_ms`, `POST /api/cluster/nodes/remove`) and their permissions instead
  of `/api/v1/...` paths that never existed, `cluster promote` / `demote` say
  that no route exists, and every command that changes nothing exits
  non-zero. **Upgrade note:** a script that wrote through a worker's API gets
  `409`; send it to the main node.
