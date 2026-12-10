- **The OWASP CRS rules now enforce a request content-type policy, and the
  admin API refuses an invalid host `defense_config` field instead of
  resetting the host.** Three CRS rules that were missing from the converted
  set are added at paranoia level 1: CRS-920420 refuses a request whose
  `Content-Type` names a media type off the allowed list, CRS-920480 refuses a
  `charset` off the allowed charset list, and CRS-920530 refuses a
  `Content-Type` with more than one `charset`. The lists are the new `[owasp]`
  keys `allowed_request_content_types` and
  `allowed_request_content_type_charsets`. The media-type policy refuses the
  serialization formats the WAF cannot read into and lets ordinary uploads
  through. Its default list is CRS's six types
  (`application/x-www-form-urlencoded`, `multipart/form-data`, `text/xml`,
  `application/xml`, `application/soap+xml`, `application/json`); the formats
  prx-waf's body readers parse (`application/*+json`, `application/*+xml`,
  `text/json`, `multipart/related`); `text/plain`, `application/octet-stream`
  and `application/csp-report`; gRPC, gRPC-Web and protobuf
  (`application/grpc`, `application/grpc+*`, `application/grpc-web*`,
  `application/x-protobuf`); and media, fonts, documents, archives and
  line-delimited JSON (`image/*`, `audio/*`, `video/*`, `font/*`,
  `application/wasm`, `application/pdf`, `application/zip`,
  `application/gzip`, `application/x-ndjson`,
  `application/x-sentry-envelope`). A host can replace the media-type list
  with `defense_config.allowed_request_content_types`; `["*/*"]` switches the
  policy off. **Behaviour changes:** on a host with the CRS on, a request
  whose media type is off the list is refused with 403 at the default anomaly
  threshold. That includes YAML (`application/yaml`, `application/x-yaml`,
  `text/yaml`), plist, `application/x-amf`,
  `application/x-java-serialized-object`, msgpack, CBOR, BSON and any other
  unlisted type; add the type to the host's list or the global list, or
  disable the rule with `prx-waf rules disable CRS-920420`. A request without
  a `Content-Type` is not affected. The CRS-920480 check reads the `charset`
  parameter name in any case, where CRS reads only lowercase. The admin API
  now answers a host create or update whose `defense_config` sets a field to
  an unusable value with 400 naming the field, where it used to store it; and
  a stored `defense_config` with one unreadable field now keeps every other
  field and logs the field's name, where it used to reset every setting of
  the host to the default, switching all of its detectors back on. Keys
  `defense_config` does not know are still ignored, in API writes and stored
  rows alike, and are now logged at WARN by name.
