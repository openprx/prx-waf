- **HTTP/3 no longer accepts 0-RTT early data.** The HTTP/3 listener used to
  accept TLS 1.3 early data, so a request sent in the first flight of a resumed
  connection could be replayed, and a replayed copy reached the origin with
  nothing in the WAF to detect it. Early data is now off. Behaviour change:
  a client always completes the handshake before its first HTTP/3 request,
  which costs one round trip on resumed connections. There is no setting for
  this.
