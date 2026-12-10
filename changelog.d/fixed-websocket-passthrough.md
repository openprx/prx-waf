- **WebSocket connections are relayed as the bytes arrive, and only a real
  WebSocket handshake opens one.** After a `101 Switching Protocols` the
  client's bytes went through the request body inspector, so a small message
  was held until 64 KiB had accumulated, which stalled chat, subscriptions and
  other interactive protocols, and a connection was cut once 10 MiB had passed.
  Bytes after the switch now pass untouched and uninspected, as a tunnel, and
  are counted in the debug log when the connection ends. Since nothing past
  the switch is inspected, the switch itself is checked: an origin's `101` is
  relayed only when the request and the response are both HTTP/1.1 and it
  carries `Upgrade: websocket` and the `Sec-WebSocket-Accept` answer to the
  client's key, otherwise the client gets `502` and nothing is relayed
  (`prxwaf_budget_events_total{subsystem="upstream_response",
  limit="unverified_upgrade"}`); a WebSocket upgrade request that declares a
  body is refused with `400`. The check cannot catch an origin endpoint that
  copies attacker-chosen request values into its response headers: the
  client picks the key, so such an endpoint can be made to send the right
  answer and open an uninspected channel, and should not be reachable through
  the WAF. Only WebSocket upgrades are forwarded; other
  upgrade tokens such as `h2c` are removed before the origin, as before.
