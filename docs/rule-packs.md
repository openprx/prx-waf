# Signed rule packs

The OWASP CRS the WAF runs is a *rule pack*: a directory of YAML rule files,
their wordlists in `data/`, and a manifest, `pack.toml`. The process starts
with the pack in `[owasp] rules_dir`. With `[rule_packs] store_dir` set, an
administrator can install another pack while the process runs, see what it
changes, approve it, try it on part of the traffic first, and roll back, with
no restart and no dropped connection. A pack is accepted only when a key the
configuration trusts has signed it.

## The pack format

A pack is a directory, or a `.tar` / `.tar.zst` archive of one:

```
pack.toml          the manifest
pack.toml.sig      the signature: 128 hex characters
*.yaml             rule files (top level only)
data/*             wordlists for `pm_from_file`
```

`pack.toml` is the A10 manifest plus a version and the file list:

```toml
name = "owasp-crs"
version = "4.25.0-2"
upstream = "OWASP CRS v4.25.0"
declared = 297          # at least this many rules declared,
request_rules = 235     # compiled for the request phase,
response_rules = 59     # and for the response phase

[[files]]
path = "sqli.yaml"
sha256 = "9f2c…"        # 64 hex characters

[[files]]
path = "data/unix-shell.data"
sha256 = "41d0…"
```

`pack.toml.sig` is the Ed25519 signature over the exact bytes of `pack.toml`,
hex-encoded. Every file is listed with its SHA-256, so the signature pins the
whole pack. Paths are `<name>.yaml` at the top level or `data/<name>`, names of
`[A-Za-z0-9._-]`; anything else is refused. A file the archive holds but the
manifest does not list (a README) is reported and never installed. Links and
devices in an archive are refused.

A pack's **digest** is the A10 digest of the files it installs (`sha256:…`
over the rule files, the wordlists and `pack.toml`), the same value
`GET /ready`, `GET /api/rules/registry` and the startup log report once it
runs.

### Signing a pack

With OpenSSL 3 and an Ed25519 key kept offline:

```bash
openssl genpkey -algorithm ed25519 -out pack-signing.pem        # once
openssl pkey -in pack-signing.pem -pubout -outform DER | tail -c 32 | xxd -p -c 64
                                                                 # the public key for trusted_keys
openssl pkeyutl -sign -rawin -inkey pack-signing.pem -in pack.toml | xxd -p -c 128 > pack.toml.sig
tar -C pack-dir -cf pack.tar .                                   # optional: zstd pack.tar
```

## Configuration

```toml
[rule_packs]
store_dir = "/var/lib/prx-waf/rule-packs"   # relative: against the config file's directory
trusted_keys = ["3f1c…"]                    # Ed25519 public keys, 64 hex characters each
allow_unsigned = false                       # development only
keep = 5                                     # installed packs kept on disk (1 to 50)
max_pack_bytes = 8388608                     # archive and unpacked files each (64 KiB to 10 MiB)

[[rule_packs.sources]]
name = "crs"
url = "https://rules.example/prx-waf/crs-latest.tar.zst"
```

Without `store_dir` nothing can be installed; `rules reload` still recompiles
the `[owasp] rules_dir` pack. Without `trusted_keys` every pack is refused,
unless `allow_unsigned = true`, which accepts a pack with no signature or one
no trusted key made, logs a WARN for each, and is meant for development only.
The trusted keys are configuration only: no API call can add one.

## Installing, approving, canary, rollback

| Step | CLI | Admin API |
|---|---|---|
| Install from a file or directory | `prx-waf rules import <path>` | `POST /api/rule-packs` (archive body) |
| Install from an approved source | `prx-waf rules import <url>`, `rules update [<source>]`, `sources update/sync` | `POST /api/rule-packs/fetch` `{"source": …}` or `{"url": …}` |
| Show installed packs, the canary, history | `prx-waf rules packs` | `GET /api/rule-packs` |
| Diff against the pack in force | (printed by import) | `GET /api/rule-packs/{digest}` |
| Approve | `prx-waf rules approve <digest>` | `POST /api/rule-packs/{digest}/approve` |
| Canary | `prx-waf rules canary <digest> --percent 10 [--site CODE]…` | `POST /api/rule-packs/{digest}/canary` `{"percent": 10, "sites": [...]}` |
| Promote / abort the canary | `prx-waf rules promote` / `rules abort` | `POST /api/rule-packs/canary/promote` · `/canary/abort` |
| Roll back | `prx-waf rules rollback` | `POST /api/rule-packs/rollback` |
| Recompile the pack in force | `prx-waf rules reload` | `POST /api/rule-packs/reload` |
| Approve / withdraw a source URL | `prx-waf sources add <name> <url>` / `sources remove <name>` | `POST /api/rule-packs/sources` · `DELETE /api/rule-packs/sources/{name}` |

The CLI commands call the admin API of the running process
(`[api] listen_addr`) with the admin JWT in `PRX_WAF_ADMIN_TOKEN`, so the
process that serves traffic is the one that changes. Every API write is
admin-only, refused on a cluster worker, and recorded in the audit log with
the administrator, the action and the pack's digest.

**Install** verifies the signature and every hash, writes the pack to
`<store_dir>/packs/<digest>/`, compiles it in a staging CRS that serves no
request, and refuses it unless that compile is complete (no source that fails
to parse, no rule with an invalid value or a missing wordlist, at least the
counts its manifest states). The answer lists the rules added, removed and
changed (by rule id, a rule counts as changed when anything in its YAML
changed), the wordlists changed, and the compiled counts before and after.
The pack waits for approval; the request path is unchanged.

**Approve** verifies and compiles the pack again from disk, applies the
operator overrides in force to it, and swaps it in atomically: a request in
flight finishes on the pack it started with, the next request runs the new
one, and the response phase follows. Approving any installed pack is also how
an older version is pinned again.

**Canary** runs an installed pack instead of the pack in force for a share of
requests, chosen by a hash of the request id (so the header and body phases of
one request run the same pack), or for every request of the listed sites.
`GET /api/rule-packs` shows evaluations and detections for the pack in force
and the canary side by side. **Promote** approves the canary; **abort** drops
it. The response phase keeps running the pack in force.

**Rollback** puts back the pack that was in force before the last approval or
promotion (the `[owasp] rules_dir` pack when that was it), in one action.
Repeated rollbacks walk further back, up to `keep` steps.

**Reload** compiles the pack in force again from disk: for an installed pack
after verifying it again, for the `[owasp] rules_dir` pack by reading the
edited files. A pack that does not compile is not swapped in.

Any failure, at any step, leaves the pack in force untouched.

## Pinning and restart

`<store_dir>/state.json` records the pack in force and the canary by digest.
At start the process loads the `[owasp] rules_dir` pack, then verifies and
compiles the pinned pack and swaps it in. A pinned pack that no longer
verifies (a file changed on disk, its key no longer trusted) is logged at
ERROR and the `[owasp] rules_dir` pack stays in force. `keep` bounds the
installed packs on disk; the pack in force, the canary, packs a rollback can
reach and packs waiting for approval are never removed.

## Sources

A source is a name and the exact URL fetched: `https://`, or `http://` to a
loopback address. Configured sources come from `[[rule_packs.sources]]`; more
can be approved through the API and are kept in `state.json`. A fetch follows
no redirect, times out after 60 seconds and stops at `max_pack_bytes`. A pack
fetched from a source is verified exactly like an upload: the source decides
where a pack comes from, the signature decides whether it is accepted.

## Clusters

The cluster Main publishes the pack in force and the canary as the policy
kind `rule_pack`, files included. Each worker verifies the signature with its
own `trusted_keys` and every hash before it installs and compiles the pack, so
a worker never runs a pack its own configuration does not trust. A worker
needs `[rule_packs] store_dir` and the same `trusted_keys`; one without a
store keeps its own pack and logs a WARN once. Pack operations are writes and
go to the Main, like every other policy change.

## Limits

- The response phase runs the pack in force, never the canary. Whether the
  response phase runs at all is decided at start (a pack with response rules
  at start); a pack approved later that adds the first response rules needs a
  restart for them to be evaluated.
- The diff compares rules by id. A rule moved between files with the same
  content shows no change.
- Signing is done outside the WAF; there is no key management in it.
