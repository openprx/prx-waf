- **Backend pools stored through the admin API now carry live traffic, the
  same way pools from the config file do.** A site's `lb_backends` rows were
  written and listed but never reached the proxy: the database projection left
  the pool empty, and startup built pools only for config-file sites, so every
  request of an API-defined site kept going to its single `remote_host`, also
  after a restart. The rows now map onto the same runtime site config as a
  config-file `[[hosts]]` entry (enabled rows, in creation order; a non-empty
  pool turns load balancing on), at startup and on every write. Creating,
  updating (`PUT /api/lb-backends/{id}`, new: weight, enabled, address) and
  deleting a backend, and creating, updating and deleting a site, take effect
  at once: the pool is rebuilt and swapped in one step, backends kept across
  the swap keep their observed health, and the replaced pool's health check
  stops. Health checks take a failed backend out of a database pool as they do
  for a config-file one, and the `backend_down` notifier watches pools added
  after startup. Site writes accept `load_balance_strategy` (`round_robin`,
  `weighted_round_robin`, `ip_hash`, `least_connections`; stored in
  `load_balance_stage` as 0, 1, 2, 3). Site and backend write responses carry a
  `runtime` object: `applied`, `backends`, `strategy`, and a `reason` when the
  stored change is not live. **Precedence:** a config-file site owns its route;
  a database site on the same `host:port` is stored but not served, is named in
  a startup WARN, and its writes answer `runtime.applied: false`. Before, the
  database site took the route over at runtime and lost it again at the next
  start. Backend writes are now checked before they are stored: the site must
  exist, the port must be 1 to 65535, the weight 1 to 10000, the host a
  hostname, an IPv4 address or a bracketed IPv6 address, and one site cannot
  list the same `host:port` twice. A site or backend write whose
  `remote_host` or `backend_host` does not resolve from the node is refused with
  `400` and nothing is stored. A host that does not resolve can no longer take
  down requests: the proxy handed Pingora a `host:port` string, which Pingora
  resolves with the blocking resolver and panics on when the name does not
  resolve, so every request that picked such an upstream or pool member was
  dropped. Every peer is now built from an address resolved without panicking
  (an IP address without a lookup); a pool member that does not resolve is
  skipped and marked down until the health check, which re-resolves names
  every 10 seconds, finds it again, a site whose only upstream does not
  resolve answers `502`, and startup names each such host in a warning while
  serving every other site. In a cluster, site and backend changes are not
  pushed to workers; a worker picks them up from the database when it starts.
