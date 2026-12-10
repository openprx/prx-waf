- **WebSocket and other upgraded connections are relayed as the bytes arrive.**
  After a `101 Switching Protocols` the client's bytes went through the request
  body inspector, so a small message was held until 64 KiB had accumulated,
  which stalled chat, subscriptions and other interactive protocols, and a
  connection was cut once 10 MiB had passed. Upgraded bytes now pass untouched
  and uninspected, as a tunnel, and are counted in the debug log when the
  connection ends. Body bytes a client sent before the switch are still
  inspected before they are relayed.
