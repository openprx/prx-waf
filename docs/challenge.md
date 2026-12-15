# Interactive challenge

A custom rule with action `challenge` asks a client to show it runs a browser
before its request goes on. The check is self-hosted: no third-party service,
no CAPTCHA, nothing loaded from another origin. A browser solves a short
proof of work in JavaScript and receives a signed clearance cookie; a client
that cannot run the page gets an explicit non-interactive policy instead.

## Flow

1. A request matches a `challenge` rule (header phase).
   - It carries a valid clearance cookie: the rule passes and the rest of the
     pipeline runs as usual (other rules can still block it).
   - It is a **browser navigation**: method `GET` or `HEAD`, an `Accept`
     header naming `text/html`, and a path outside the site's
     `api_path_prefixes`. The WAF answers `403` with the challenge page.
     Nothing reaches the origin.
   - Anything else gets the site's **non-interactive policy** (below).
2. The page holds a challenge token signed for this site, the client binding
   and the user agent, valid for five minutes. Its script finds a counter `n`
   such that `SHA-256(token ":" n)` starts with `difficulty` zero bits (16 by
   default: about 65 000 hashes, well under a second in a browser) and posts
   the token, `n` and the original path to
   `POST /.well-known/prx-waf/challenge`.
3. The WAF verifies the token's signature, its age, its binding and its
   difficulty (not below the site's current one), then the work. On success
   it answers `303 See Other` to the original path with the clearance cookie.
   The return path must be a same-origin relative path (one leading `/`, no
   `//`, no backslash, whitespace or control character); anything else
   redirects to `/`, so the endpoint is never an open redirect.
4. The browser follows the redirect with the cookie and passes.

A `log_only` site serves no page: a `challenge` match is recorded as
`log_only` like any other detection. A match in the **body phase** always gets
the non-interactive policy, because the request body cannot be replayed after
a page.

`/.well-known/prx-waf/challenge` is answered by the WAF on every guarded site
and never forwarded; any method other than `POST` gets `405`.

## The clearance cookie

```
Set-Cookie: prxwaf_clearance=<value>; Path=/; Max-Age=<ttl>; HttpOnly; SameSite=Lax[; Secure]
```

`Secure` is added when the request arrived over TLS (always on HTTP/3). The
value is `1.<expiry>.<key id>.<tag>`, the tag an HMAC-SHA256 under the
installation secret over the site code, the expiry, the client binding and a
SHA-256 digest of the `User-Agent`. It is compared in constant time; checking
one costs a single HMAC. A cookie replayed from another network, by another
browser or on another site does not verify, nor does one whose expiry was
edited. A lifetime shortened after a cookie was issued applies to it too.

The client binding is either the exact address (`ip_binding = "ip"`) or its
network (`"prefix"`, the default: `/24` for IPv4, `/64` for IPv6), which
survives the address changes of mobile clients and IPv6 privacy addresses.

## Settings per site

| Key | Default | Range | Meaning |
|---|---|---|---|
| `difficulty` | 16 | 4..=24 | Leading zero bits of the proof of work; each step doubles the work |
| `clearance_ttl_secs` | 3600 | 60..=604800 | Lifetime of the clearance cookie |
| `ip_binding` | `prefix` | `ip`, `prefix` | What the clearance is bound to besides site and user agent |
| `ipv4_prefix` | 24 | 8..=32 | Bits kept under `prefix` |
| `ipv6_prefix` | 64 | 16..=128 | Bits kept under `prefix` |
| `non_interactive` | `block` | `block`, `too_many_requests`, `log` | What a request that cannot be shown the page gets: refused with the rule's status (403 by default), refused with 429, or recorded as `log_only` and let through |
| `api_path_prefixes` | none | at most 32, each starting with `/` | Paths that never get the page |

Set them in the config file:

```toml
[[hosts]]
host = "shop.example"
# ...
[hosts.challenge]
difficulty = 18
non_interactive = "too_many_requests"
api_path_prefixes = ["/api/"]
```

(checked at start; an unknown key or a value out of range stops the start),
through `GET`/`PUT /api/challenge/{host_code}` (an operator of the site; `422` for a value
out of range, `400` for an unknown field; applied to the live site at once
and published to the cluster with the site), or on the admin UI's Bot
Detection page under Challenge settings. The custom rule itself is written as
any other (`"action": "challenge"`); its answers carry a note on who gets the
page.

## Secret

Tokens and cookies are signed with one per-installation secret from the
environment:

| Variable | Meaning |
|---|---|
| `PRXWAF_CHALLENGE_SECRET` | The signing secret, at least 32 bytes (e.g. `openssl rand -hex 32`) |
| `PRXWAF_CHALLENGE_SECRET_PREVIOUS` | The secret before the last rotation, while a rotation is in progress |

Without `PRXWAF_CHALLENGE_SECRET` the process makes up a random secret at
start and logs a warning: clearances then end with the process and are not
honoured by any other node. A secret shorter than 32 bytes stops the start.

**Rotation.** Move the current value to `PRXWAF_CHALLENGE_SECRET_PREVIOUS`, set
a new `PRXWAF_CHALLENGE_SECRET`, restart (or upgrade in place). New cookies are
signed with the new key; cookies signed with the previous key keep verifying
for one clearance lifetime after the restart, which is as long as any of them
can live, and are refused after that. Remove the previous secret at the next
restart.

**Clusters.** The secret is configuration, not cluster policy: it does not
travel over the cluster channel. Set the same `PRXWAF_CHALLENGE_SECRET` on
every node so a clearance earned through one node is honoured by all of them.
The per-site settings travel with the site like every other site setting.

## Protocols

HTTP/1.1, HTTP/2 and HTTP/3 share the engine's decision and answer the same
page, verification and cookie (HTTP/3 always sets `Secure`).

## Metrics

`prxwaf_challenge_events_total{event="issued|solved|failed|non_interactive"}`,
`prxwaf_challenge_clearance_checks_total{result="valid|expired|rejected"}`,
`prxwaf_challenge_solve_seconds` (time from the page to its verified
solution), and `prxwaf_requests_total{action="challenge"}` for every request
the WAF answered with the page or the verification. Each page is also a
`security_events` row with action `challenge`. See `docs/metrics.md`.

## Limits

- A proof of work raises the cost of automated traffic; it does not prove a
  human is present. A determined client can run the script.
- A solved token can be posted again within its five minutes by the same
  client (same binding); it earns that client another cookie and nothing more.
- The clearance cookie reaches the origin like any other cookie.
