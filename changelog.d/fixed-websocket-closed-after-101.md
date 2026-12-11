- **A WebSocket connection stays open after the `101` however fast the origin
  answers the handshake.** Pingora 0.9.1 could take the end of the handshake
  request for the end of the upgraded stream when the origin's `101` was read
  first, and then closed both connections right after the client had received
  the `101`. It happened when the origin answered faster than the proxy thread
  got from sending the request to relaying, most likely with a nearby origin on
  a busy or CPU-throttled host. pingora-proxy carries the fix upstream merged
  on its main branch (from cloudflare/pingora#1051) until a release does.
