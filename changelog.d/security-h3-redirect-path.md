- **The HTTP/3 front end no longer follows upstream redirects or honours proxy
  environment variables, and refuses a backslash in the request path.** Only
  deployments with `[http3] enabled = true` (off by default) were affected.
  When an origin answered with a redirect, the HTTP/3 forwarder followed it
  itself, sending the client's custom request headers to the new target and
  returning that target's response to the client, so an origin with an open
  redirect let any client read internal services reachable from the WAF host,
  including cloud metadata endpoints that require a header such as
  `Metadata-Flavor: Google`. It also sent origin traffic through `HTTP_PROXY`
  or `ALL_PROXY` when set, unlike HTTP/1.1 and HTTP/2. Redirects are now relayed
  to the client unchanged and proxy variables are ignored. Separately, the
  forwarder re-parsed the request target after inspection and turned `\` into
  `/`, so `/\admin` passed a `/admin` URL deny rule and reached the origin as
  `//admin`; a request whose `:path` contains a backslash in its path is now
  answered 400 before routing and counted as a blocked request under
  `host="__other__"`. A backslash in the query string is still forwarded. No
  configuration change is needed.
