- **A site defined in the config file keeps its `host_code` across
  restarts.** A `[[hosts]]` entry got a random `cfg-` code at every start, so
  `GET /api/rate-limits/{host_code}`, security events and attack logs named
  the same site differently after each restart. The code is now `cfg-` and
  the first 12 hex digits of the SHA-256 of the site's `host:port` (host
  lower-cased): the same at every start and on every node with the same
  config file. Two entries on the same `host:port` still get distinct codes:
  the later one gets a code of its own and startup logs a WARN naming both.
  Events recorded before the upgrade keep the old random code.
