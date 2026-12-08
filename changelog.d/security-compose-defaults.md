- **The shipped compose files no longer expose the database or ship known
  credentials, and cluster nodes no longer share key material.** The Postgres
  port is no longer published by `docker-compose.yml` or
  `docker-compose.firedrill.yml` (the WAF reaches the database over the compose
  network); `docker-compose.test.yml` is a new, standalone, loopback-only test
  database for the live-Postgres tests. Every compose file now requires
  `POSTGRES_PASSWORD` and `PRXWAF_DB_PASSWORD` from `.env`, and the WAF connects
  as a new unprivileged role, `prx_waf_app`, instead of the database superuser.
  The fire-drill profile reads `JWT_SECRET`, `MASTER_KEY` and `ADMIN_PASSWORD`
  from the environment, publishes its admin port on `127.0.0.1` only, and the
  old built-in fire-drill secret is rejected at startup along with any
  `JWT_SECRET` containing `not-for-prod` or `change-me`. In the cluster compose
  file each node now has its own certificate volume holding only the CA
  certificate and that node's own key pair (the CA key only on node-a), all
  mode 0600; admin ports are bound to `127.0.0.1`, each worker has its own join
  token (`PRXWAF_CLUSTER_JOIN_TOKEN_B`, `_C`), and the cluster nodes' admin API
  rate limit is back to the default of 100 requests per second. All services
  drop every Linux capability except `NET_BIND_SERVICE` (the WAF no longer
  holds `NET_ADMIN`) and set `no-new-privileges`. `prx-waf cluster cert-init`
  now writes its files with mode 0600 and refuses to overwrite an existing CA
  unless `--force` is given. **Upgrading:** existing Postgres volumes are not
  changed by the new variables, because Postgres applies the password and runs
  the init script only on an empty data directory. Before starting the new
  files, set `POSTGRES_PASSWORD` and `PRXWAF_DB_PASSWORD` in `.env`, rotate the
  superuser password, create `prx_waf_app` and hand it the database objects as
  described in `.env.example`. Clients that used the published port (`psql`,
  tests) must use `docker compose exec postgres psql` or
  `docker-compose.test.yml`. Operators who ever ran these files on a
  network-reachable host should rotate the database passwords, `JWT_SECRET` and
  `MASTER_KEY`, and rebuild any fire-drill instance. Cluster volumes created
  by the old layout hold the CA key and every node key in one shared volume:
  run `cluster-init` (it mints a new CA into the new private scratch volume),
  start the cluster, then remove the old `<project>_cluster_certs` volume by
  name. Do not use `down -v` for this: it also deletes the database volume.
