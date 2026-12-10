- **A request with several `Cookie` lines reaches the origin with one.** The
  WAF inspected the lines joined with `"; "` but forwarded them as they came,
  and origin servers join repeated lines differently: gunicorn, wsgiref, the
  Werkzeug development server and Tornado join them with `,`, so the
  application could read cookie names and values other than those inspected.
  The origin now receives the inspected join as its only `Cookie` line, over
  HTTP/1.1, HTTP/2 (whose clients split cookies into separate fields, which
  RFC 9113 requires to be joined this way for HTTP/1.1) and HTTP/3 alike. A
  single `Cookie` line is forwarded byte for byte, and the existing bounds on
  repeated lines and on the folded size still refuse a request with `431`
  before anything is forwarded. No configuration change.
