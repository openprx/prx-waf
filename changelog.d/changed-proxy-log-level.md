- **The per-request "Proxying host → upstream" line is logged at `debug`, not
  `info`.** At the shipped `RUST_LOG=info` it was one line per proxied request,
  so a request flood was also a log flood. Raise the gateway's log level to
  `debug` to see it again.
