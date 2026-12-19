- **WebSocket, HTTP/1.1, and HTTP/2 connections no longer stall in the proxy
  relay when an endpoint writes before it reads.** The proxy stopped reading a
  side while a write to that side was blocked. An origin or a client that does
  not read while its own write is blocked then waited for the proxy and the
  proxy for it, and with more in flight than the buffers hold the connection
  stayed open and silent for good. While 0.4.0's Known Limitations entry named
  WebSocket only, ordinary HTTP/1.1 and HTTP/2 uploads whose origin streams its
  response during the upload (or where the client finishes uploading before
  reading the response) hit the same stall. The two directions are now relayed
  independently, with the same bounded buffers as before, for WebSocket,
  HTTP/1.1 and HTTP/2 clients (subject to the OS TCP receive-buffer limit on an
  endpoint that stops reading, such as Linux `net.ipv4.tcp_rmem`). Two
  behaviours change with it: an expired `[proxy.upstream_timeouts] write_ms`
  now closes a WebSocket connection, where it used to drop the client's bytes
  and leave the connection open; and a request body refused after the origin's
  response has started cuts the connection, so that the refusal page cannot end
  up inside that response.
