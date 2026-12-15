- **Declarative configuration, drift and a Helm chart.** `prx-waf apply -f
  <dir|file>`, `prx-waf diff` and `prx-waf export` keep sites, backends, rate
  limits, API policies, custom rules, rule overrides and the semantic policy in
  YAML or JSON files: versioned documents (`apiVersion: prx-waf/v1`), stable
  keys, a dry-run plan, idempotent apply through the admin API (validation,
  approvals and audit rows included), deletion only with `--prune`, secrets
  only as digests or masks, `${env:NAME}` for values kept out of Git. Every
  apply records a configuration revision (migration 0027); `GET
  /api/config/drift` and the new admin page "Config Drift" list what differs
  from it. The commands that call the admin API also take
  `PRX_WAF_ADMIN_URL` and, without a token, `PRX_WAF_ADMIN_USER` /
  `PRX_WAF_ADMIN_PASSWORD` for scheduled jobs. The Helm chart
  `deploy/helm/prx-waf` deploys a standalone node or a Main with workers
  (non-root, read-only root filesystem, `/ready` probes, migration hook,
  PodDisruptionBudget, Secrets by reference only, optional GitOps apply
  Job/CronJob); it is not an Ingress Controller. See
  `docs/declarative-config.md` and `docs/kubernetes.md`.
