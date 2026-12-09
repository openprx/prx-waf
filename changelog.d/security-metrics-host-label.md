- **A client can no longer choose the `host` label of the `/metrics`
  exposition.** The gateway labelled its request metrics with the `Host`
  header or HTTP/3 `:authority` exactly as the client sent it, before routing
  and for unrouted requests too, and the metrics library wrote label values
  unescaped. One unauthenticated request with a crafted `Host` could make
  every later scrape unparseable until a restart, leaving monitoring and
  alerting blind, and junk hostnames could use up the bounded host slots the
  configured sites need. The `host` label is now the configured host a
  request routed to, interned only after routing; requests that match no
  configured host are counted under the fixed `host="__unrouted__"` value; a
  configured name outside hostname, IP-literal and port syntax is counted
  under `host="__invalid__"`; and configured hosts hold their slots from
  startup. prometheus-client is updated to 0.25.2, which escapes label
  values, and the histogram catch-all bucket keeps its `le="+Inf"` spelling.
  The two fixed values add 56 series: the worst case is now
  `28 × max_host_labels + 299` (3 883 at the default). Per-hostname counts of
  unrouted requests are no longer in the metrics; the log still names the
  host. No configuration change is needed.
