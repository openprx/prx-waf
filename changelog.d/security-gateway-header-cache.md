- **Every request header line is inspected, the response cache is off by
  default and opt-in per site, and the WAF's own refusals can no longer be
  cached or sniffed.** A header value that was not valid UTF-8 was left out of
  the view the detectors read while the origin still received it; every line
  of every header, repeated or not, now enters that view, with its valid UTF-8
  runs decoded as UTF-8 and only the bytes that break the encoding decoded one
  for one as Latin-1, and each such line is counted as
  `prxwaf_budget_events_total{subsystem="request_headers",limit="non_utf8_value"}`
  (`response_headers` for inspected responses). The client address taken from
  `X-Forwarded-For` stops at a right-most hop that is not UTF-8 and falls back
  to the peer. The response cache was on for every site and could store
  responses that were partial, user-specific, varied on headers outside its
  key, or encoded in a coding other clients sharing the entry could not
  decode. It is now off unless `[cache] enabled = true` and `[cache] hosts`
  lists the site (the `host` of a configured site, case-insensitive);
  `enabled = true` alone caches nothing, and `configs/default.toml` ships with
  `enabled = false`. For a listed site only `GET`/`HEAD` requests without a
  body, `Authorization`, `Proxy-Authorization`, `Cookie`, `Upgrade`, `Range`,
  `If-Range` or conditional headers use the cache, and only when their `Host`
  is exactly the site's canonical spelling (any other spelling, another port
  or an explicit default port included, bypasses the cache), their path and
  query are valid UTF-8, and their `Accept-Encoding` still accepts an
  unencoded body.
  `Accept-Encoding` is read as whole tokens with their weights (`q=0` refuses
  a coding, `*` accepts every coding not listed, `x-gzip` is `gzip`) to pick
  the request's `br`, `gzip`, `deflate` or `identity` bucket, and a response
  is stored only if its `Content-Encoding` is absent, `identity` or that
  bucket's coding. Only `200` responses without `Set-Cookie`, with no `Vary`
  other than `Accept-Encoding`, whose `Cache-Control` explicitly opts in to
  shared caching (`public` or `s-maxage`, and none of `no-store`, `no-cache`,
  `private`) are stored; a bare `max-age` does not qualify. The lifetime is
  `s-maxage`, else `max-age`, capped at `max_ttl_secs`; a bare `public` is
  held for `default_ttl_secs`, also capped. A response without
  `Cache-Control` (an `Expires` header alone does not count), with a zero
  lifetime or one that is not plain digits, with
  `must-revalidate`/`proxy-revalidate` and no lifetime, or with an
  unterminated quoted string in `Cache-Control` is not stored, a comma inside
  a quoted string no longer splits directives, and each entry now expires
  after its own lifetime rather than after `max_ttl_secs`. A
  `default_ttl_secs` or `max_ttl_secs` above one year is now a configuration
  error instead of a startup abort. Over HTTP/1.1 and HTTP/2, block pages and
  the WAF's plain-text refusals carry `Content-Type`,
  `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, and the
  WAF's own `302` redirects carry the last two. **Operator action:** a
  deployment that relied on the old cache-every-site default caches nothing
  after upgrading; to keep caching, set `[cache] enabled = true`, list the
  sites in `[cache] hosts`, and make sure their origins send
  `Cache-Control: public` or `s-maxage` for the responses that may be shared.
  Startup logs a warning when `enabled = true` lists no site.
