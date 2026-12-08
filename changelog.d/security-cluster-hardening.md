- **Cluster election, join and rule sync are hardened against a misbehaving
  member.** A node now follows a Main only on a verifiable proof, and the
  election, join and heartbeat paths no longer take a member's word for which
  node leads the cluster. Votes and Main proofs are bound to a cluster epoch
  that the configured Main opens with the cluster CA key at every start, so
  election certificates from an earlier run of the cluster, or from an earlier
  version, are not accepted; no CA rotation is needed for that. Restarting the
  configured Main makes it the Main again, provided its clock was never more
  than 5 minutes ahead: cluster clocks must agree within 5 minutes (NTP), and a
  node refuses an epoch dated further ahead of its own clock. Configure exactly
  one node with `role = "main"`. This protection needs a configured Main that
  holds the cluster CA key, as in the shipped configs; clusters where every
  node is `auto` get it with persisted cluster state in a later release. Rotate
  the cluster CA only if a member may have been compromised before the upgrade
  and the CA key may have reached it (`cluster.replicate_ca_key`, or a CA key
  file readable by others). Synced allow rules broad enough on their own to
  exempt every client from inspection are dropped and counted (override:
  `cluster.accept_broad_synced_allow`). Cluster nodes refuse to start when
  their key files are readable by group or others, and `MASTER_KEY` rejects
  placeholder values. New settings: `cluster.main_eligible`, pinned seeds
  (`node_id@host:port`); the shipped three-node configs are now a pinned full
  mesh. The cluster protocol moves to `prx-cluster/2` (version 1 peers are
  still accepted). Upgrade by stopping the whole cluster and starting every
  node on the new version, the configured Main first: a cluster with nodes on
  both versions keeps following its Main but cannot fail over until every node
  runs the new version.
