# Kubernetes: the Helm chart

`deploy/helm/prx-waf` installs PRX-WAF on Kubernetes as one standalone node or
as a Main with workers (the cluster model of `docs/cluster-guide.md`). It is a
chart for the WAF as a reverse proxy in front of your services. **It is not an
Ingress Controller**: it does not read `Ingress` or `Gateway` objects. Sites
are configured through the admin API, the UI, or declaratively from Git with
`prx-waf apply` (`docs/declarative-config.md`); put the WAF's Service behind a
cloud load balancer, or behind your existing ingress as an upstream.

## What it deploys

| Object | Purpose |
|--------|---------|
| StatefulSet `<name>-main` (1 pod) | the standalone node, or the cluster Main (holds the cluster CA key, the only write entry) |
| StatefulSet `<name>-worker` (`cluster.workers` pods) | cluster workers, only with `cluster.enabled` |
| Service `<name>` | the proxy (HTTP 80, HTTPS 443 → 8080/8443 in the pod) on every node |
| Service `<name>-admin` | the admin API and UI of the Main (9527), ClusterIP |
| Service `<name>-peers` (headless) | stable pod names for the cluster mesh (QUIC, UDP 16851) |
| ConfigMap `<name>-config` | one TOML per node, from `values.yaml` |
| PVC `data-<pod>` | `/app/data`: the signed rule pack store and GeoIP databases |
| Job `<name>-migrate` (hook) | schema migrations before the pods of an install or upgrade |
| Job / CronJob `<name>-apply` | `prx-waf apply` of the declarative documents (`gitops.enabled`) |
| PodDisruptionBudget, ServiceAccount (no token), optional NetworkPolicy | |

Every pod runs as uid 65532, non-root, with a read-only root filesystem, no
capabilities, the runtime default seccomp profile and no service account
token. The writable paths are the data volume, a 64 MiB `/tmp` and, in cluster
mode, a 1 MiB memory volume for the node's own key. Probes: startup and
liveness on `/health` (the process serves), readiness on `/ready` (the rule set
is compiled and the database answers), so a pod receives traffic only when it
can filter it.

## Dependencies

- **PostgreSQL 16**, external: a managed service, CloudNativePG, or any
  operator. The chart does not run a database, because the WAF's state (sites,
  rules, events, cluster policy) lives there and its backup belongs with your
  other databases. Create the database and an unprivileged role as
  `deploy/postgres-init` does, and give the WAF that role in `DATABASE_URL`.
- **Kubernetes 1.25+** (PodDisruptionBudget `policy/v1`, seccomp field).
- **Helm 3.8+**.

## Install

```bash
kubectl create namespace waf

# Secrets: never in values.yaml. From a password manager, External Secrets,
# Sealed Secrets or SOPS; shown with kubectl for brevity.
kubectl -n waf create secret generic prx-waf-secrets \
  --from-literal=JWT_SECRET="$(openssl rand -hex 32)" \
  --from-literal=MASTER_KEY="$(openssl rand -hex 32)" \
  --from-literal=DATABASE_URL='postgresql://prx_waf_app:<password>@<host>:5432/prx_waf' \
  --from-literal=ADMIN_PASSWORD='<first admin password>'

helm install waf deploy/helm/prx-waf -n waf \
  --set secrets.existingSecret=prx-waf-secrets \
  --set image.tag=v0.4.0 \
  --set service.type=LoadBalancer \
  --set service.externalTrafficPolicy=Local

kubectl -n waf rollout status statefulset/waf-prx-waf-main
kubectl -n waf port-forward svc/waf-prx-waf-admin 9527:9527 &
curl -s http://127.0.0.1:9527/ready      # {"status":"ready"}
```

`externalTrafficPolicy: Local` keeps the client address, which IP rules and
per-client rate limits need. Behind a load balancer that adds
`X-Forwarded-For` instead, list its addresses in `proxy.trustedProxies`.

The chart refuses to render without `secrets.existingSecret`, and in cluster
mode without the certificate Secrets, rather than starting a pod that would
fail.

### A Main with workers

```bash
# 1. Certificates for the pod names (release "waf" → fullname "waf-prx-waf").
mkdir -m 0700 certs
prx-waf cluster cert-init --output-dir certs \
  --nodes waf-prx-waf-main-0,waf-prx-waf-worker-0,waf-prx-waf-worker-1

# 2. The Main gets the CA key; the workers do not.
kubectl -n waf create secret generic prx-waf-main-certs \
  --from-file=certs/cluster-ca.pem --from-file=certs/cluster-ca.key \
  --from-file=certs/waf-prx-waf-main-0.pem --from-file=certs/waf-prx-waf-main-0.key
kubectl -n waf create secret generic prx-waf-worker-certs \
  --from-file=certs/cluster-ca.pem \
  --from-file=certs/waf-prx-waf-worker-0.pem --from-file=certs/waf-prx-waf-worker-0.key \
  --from-file=certs/waf-prx-waf-worker-1.pem --from-file=certs/waf-prx-waf-worker-1.key
# Keep certs/cluster-ca.key offline afterwards (it signs new nodes).

# 3. Install with the Main only, mint one join token per worker, then add them.
helm install waf deploy/helm/prx-waf -n waf -f my-values.yaml \
  --set cluster.enabled=true --set cluster.workers=0 \
  --set cluster.mainCertsSecret=prx-waf-main-certs \
  --set cluster.workerCertsSecret=prx-waf-worker-certs
# (sign in through the port-forward; see docs/cluster-guide.md, step 3)
kubectl -n waf create secret generic prx-waf-join-tokens \
  --from-literal=waf-prx-waf-worker-0="$(mint)" \
  --from-literal=waf-prx-waf-worker-1="$(mint)"
helm upgrade waf deploy/helm/prx-waf -n waf -f my-values.yaml --reuse-values \
  --set cluster.workers=2 --set cluster.joinTokensSecret=prx-waf-join-tokens
kubectl -n waf delete secret prx-waf-join-tokens   # once both have joined
```

The members and seeds are written from `cluster.workers`, so the Main's
configuration names the workers before they exist, as in the Compose cluster
where the workers start after the Main. Every pod copies only its own key
out of the Secret into a memory volume with mode 0400, but the workers'
Secret is mounted in every worker pod, so a worker that is taken over can read
the other workers' keys (not the CA key). Where that matters, deliver the
keys with a CSI secret store driver per pod instead.

Growing the cluster later: issue a certificate for the new pod name with the
CA (`docs/cluster-guide.md`, "Adding a new node"), add it to the workers'
Secret, mint a token, then `helm upgrade --set cluster.workers=<n+1>`. The
configuration of every node changes (members and seeds), so every pod rolls,
one at a time.

## Upgrade

```bash
# 1. Back up first: migrations are forward only (docs/disaster-recovery.md).
kubectl -n waf exec waf-prx-waf-main-0 -- \
  prx-waf --config /app/configs/waf-prx-waf-main-0.toml backup -o /app/data/backups/pre-upgrade
kubectl -n waf cp waf-prx-waf-main-0:/app/data/backups/pre-upgrade ./pre-upgrade   # then store it encrypted
# 2. Read the release notes for migrations and breaking changes.
helm upgrade waf deploy/helm/prx-waf -n waf --reuse-values --set image.tag=v0.4.0
kubectl -n waf rollout status statefulset/waf-prx-waf-main
```

The `pre-upgrade` hook runs `prx-waf migrate` with the new image before any pod
changes. If a migration fails, the upgrade fails and the running pods are left
as they were; `kubectl -n waf logs job/waf-prx-waf-migrate` says why. Then the
StatefulSets roll one pod at a time, each pod waiting for `/ready`, and the
PodDisruptionBudget keeps at most one node out at a time. In-flight requests
are drained for `proxy.drainTimeoutSecs` (the pod's grace period is longer).

## Rollback

```bash
helm history waf -n waf
helm rollback waf <revision> -n waf
```

Rolling back the chart or the image is safe while the database schema is the
one the older binary knows. **Across a migration it is not**: the older binary
refuses to start on a newer schema (it does not know the newer migrations),
and migrations are not reversed. To go back across one:

1. scale the StatefulSets to 0 (`kubectl -n waf scale statefulset --all --replicas=0`);
2. restore the backup taken before the upgrade into the database with the
   older image (`prx-waf restore -i <dir> --replace`, for example from a
   one-off pod of the older image with the chart's Secret and the backup on a
   volume; docs/disaster-recovery.md);
3. `helm rollback waf <revision> -n waf`.

Changes made between the upgrade and the restore are lost; re-apply the
declarative documents afterwards (`prx-waf apply`) to put Git's configuration
back.

## Repeatable installs: what is in Git

| What | Where |
|------|-------|
| chart values (topology, ports, resources, configuration) | your `values.yaml` per environment |
| sites, backends, rate limits, API policies, custom rules, overrides, semantic policy | declarative documents (`docs/declarative-config.md`) |
| secrets | not in Git: a secret manager, or encrypted (SOPS, Sealed Secrets) |
| events, logs, users, certificates | the database (backups) |

A new cluster installed from the same values and documents has the same
configuration; `prx-waf diff -f <dir> --exit-code` confirms it.

## GitOps (Argo CD or Flux)

The flow: Git holds the values and the documents; the GitOps controller
renders the chart (`helm upgrade`); the chart's apply Job converges the WAF's
configuration on the documents after every sync, and its CronJob corrects drift
in between. The admin page **Config Drift** and `GET /api/config/drift` show
what differs from the last applied revision.

```yaml
# values-production.yaml
secrets:
  existingSecret: prx-waf-secrets
gitops:
  enabled: true
  configMap: prx-waf-declarative     # made from the documents (below)
  credentialsSecret: prx-waf-gitops  # PRX_WAF_ADMIN_USER, PRX_WAF_ADMIN_PASSWORD
  schedule: "*/15 * * * *"
  prune: false                       # true: also delete what Git does not declare
```

Argo CD, with the documents as a ConfigMap built by Kustomize next to the chart:

```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: { name: prx-waf, namespace: argocd }
spec:
  project: default
  destination: { server: https://kubernetes.default.svc, namespace: waf }
  sources:
    - repoURL: https://github.com/openprx/prx-waf
      targetRevision: v0.4.0
      path: deploy/helm/prx-waf
      helm:
        valueFiles: [$values/waf/values-production.yaml]
    - repoURL: https://git.example.com/infra.git
      targetRevision: main
      ref: values
    - repoURL: https://git.example.com/infra.git
      targetRevision: main
      path: waf/declarative          # kustomization.yaml with a configMapGenerator
  syncPolicy:
    automated: { selfHeal: true }
```

```yaml
# waf/declarative/kustomization.yaml
configMapGenerator:
  - name: prx-waf-declarative
    files: [sites.yaml, rules.yaml]
generatorOptions: { disableNameSuffixHash: true }
```

Flux: a `HelmRelease` for the chart with the same values, and a `Kustomization`
for the documents' ConfigMap. Argo CD runs Helm hooks as sync hooks, so the
migration Job runs before the StatefulSets and the apply Job after them, as
with `helm upgrade`. When only the documents change, nothing in the release
changes: the CronJob applies them at its next run, or trigger it at once with
`kubectl -n waf create job --from=cronjob/<name>-apply apply-now`. For a short
document set, `gitops.documents` in the values puts them in the release itself,
and every change re-runs the apply Job.

The apply account: an admin user without a second factor, used only by the
job, with a long random password, in a Secret the GitOps controller manages.
A pull request check can run `prx-waf diff` against production with a
read-only account to show what merging would change.

## Checking the chart

`deploy/helm/tests/render-check.sh` lints and renders the chart for the
standalone, cluster, GitOps and all-options configurations, checks the
security settings, the refusals and that no Secret is rendered, and reads
every node configuration the chart writes with the `prx-waf` binary itself.
CI runs it in the `helm` job:

```bash
cargo build -p prx-waf
HELM=helm deploy/helm/tests/render-check.sh
```

## Not covered

- An Ingress Controller (`Ingress` / `Gateway API` objects): out of scope.
- Running PostgreSQL: an external dependency.
- Horizontal autoscaling: the cluster members are declared in every node's
  configuration, so the number of workers is a chart value, not a
  HorizontalPodAutoscaler target.
- More than one Main: the Main is the cluster's single write entry and holds
  the CA key; failover is the cluster's own (`docs/cluster-guide.md`).
