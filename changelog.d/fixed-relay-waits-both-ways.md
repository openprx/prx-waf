- **A WebSocket connection or an upload no longer stalls when an endpoint writes
  before it reads.** The proxy stopped reading a side while a write to that
  side was blocked. An origin or a client that does not read while its own
  write is blocked, such as a simple WebSocket echo or a server that answers
  an upload before it has read it, then waited for the proxy and the proxy for
  it, and with more in flight than the buffers hold the connection stayed open
  and silent for good. The two directions are now relayed independently, with
  the same bounded buffers as before, for WebSocket, HTTP/1.1 and HTTP/2
  clients. Two behaviours change with it: an expired
  `[proxy.upstream_timeouts] write_ms` now closes a WebSocket connection,
  where it used to drop the client's bytes and leave the connection open; and
  a request body refused after the origin's response has started cuts the
  connection, so that the refusal page cannot end up inside that response.
