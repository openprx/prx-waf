- **Cluster election, join and rule sync are hardened against a misbehaving
  member.** A node now follows a Main only on a verifiable proof, and the
  election, join and heartbeat paths no longer take a member's word for which
  node leads the cluster. Synced allow rules broad enough to exempt every
  client from inspection are dropped and counted (override:
  `cluster.accept_broad_synced_allow`). Cluster nodes refuse to start when
  their key files are readable by group or others, and `MASTER_KEY` rejects
  placeholder values. New settings: `cluster.main_eligible`, pinned seeds
  (`node_id@host:port`); the shipped three-node configs are now a pinned full
  mesh. The cluster protocol moves to `prx-cluster/2` (version 1 peers are
  still accepted); upgrade with a whole-cluster restart, Main first.
