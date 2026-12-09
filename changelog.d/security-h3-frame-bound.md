- **HTTP/3 frames are now bounded by the request head limit.** Only deployments
  with `[http3] enabled = true` (off by default) were affected. The HTTP/3
  listener received a request's header and trailer frames, control-stream
  frames, and frames of unknown type in full before any size check, so a client
  could make the WAF hold and process oversized frames. Frames the listener must
  hold whole to parse are now refused from their declared length when it
  exceeds `[proxy.http2] max_header_list_size_bytes` (default 64 KiB) plus
  2 bytes, the same setting that limits the request head; an over-limit request
  head is still answered 431, before inspection and before any upstream request.
  Frames of unknown type are discarded as they arrive, and whatever the size of
  its frames, a stream now holds at most one incomplete frame within that limit
  plus the data just received. The warning logged for a malformed HTTP/3
  request no longer quotes the client's header bytes, and HTTP/3 refusals are
  logged with the bare client address and with any peer-supplied text capped
  and escaped. No configuration change is needed. The listener uses a patched
  copy of the `h3` 0.0.8 crate until an upstream release carries an equivalent
  fix.
