- **The OWASP CRS rules now enforce a request content-type policy, and the
  admin API refuses an invalid host `defense_config` field instead of
  resetting the host.** Three CRS rules that were missing from the converted
  set are added at paranoia level 1: CRS-920420 refuses a request by the media
  type its `Content-Type` names, CRS-920480 refuses a `charset` off the
  allowed charset list, and CRS-920530 refuses a `Content-Type` with more than
  one `charset`. CRS-920420 reads two new `[owasp]` lists. The refused list,
  `refused_request_content_types`, applies to every host and by default names
  the serialization formats the WAF cannot read into: YAML
  (`application/yaml`, `application/x-yaml`, `text/yaml`, `text/x-yaml`,
  `application/*+yaml`), Java serialization
  (`application/x-java-serialized-object`), Hessian, AMF
  (`application/x-amf`), MessagePack, CBOR, BSON, property lists, Thrift,
  Avro, Python pickle, PHP serialization, Smile and WCF binary XML
  (`application/soap+msbin1`, `application/soap+msbinsession1`). The
  allowlist, `allowed_request_content_types`, defaults to `["*/*"]`, so every
  other type passes. Upstream CRS refuses every type off its list of six; that
  parity is opt-in: list the types an application takes in
  `allowed_request_content_types`, or in a host's
  `defense_config.allowed_request_content_types`, which replaces the global
  list for that host. Entries are `type/subtype`, `type/*`, `type/prefix*` or
  `type/*suffix`. The charset list, `allowed_request_content_type_charsets`,
  defaults to `utf-8`, `iso-8859-1`, `iso-8859-15`, `windows-1252` and
  `us-ascii` for every media type. CRS-920480 also allows the UTF-16 and
  UTF-32 names for JSON bodies and the UTF-16 names for XML bodies, which
  prx-waf transcodes, and refuses them for every other type; the list may not
  name them or an alias of them (such as `utf16`, `ucs-2` or `unicode`).
  **Behaviour changes:** on a host with the CRS on, three kinds of request are
  now refused with 403 at the default anomaly threshold. The first is a
  request whose media type is on the refused list, on every host, whatever its
  allowlist says; a host that must take one of these types disables CRS-920420
  for that host with a rule override. The second is a form, multipart or text
  request that declares a UTF-16 or UTF-32 `charset`, or a `charset` off the
  list. The third is a request with an RFC 2231 `charset*` parameter.
  CRS-920480 reads the `charset` parameter name in any ASCII case, where CRS
  reads only lowercase, and skips blanks inside a quoted value. A request
  without a `Content-Type` is not affected. `prx-waf rules disable CRS-920420`
  (or 920480, 920530) switches a rule off. The admin API now answers a host
  create or update whose `defense_config` sets a field to an unusable value
  with 400 naming the field, without the value. It used to answer 422 with the
  value in the message. This includes the per-host overrides
  `allowed_request_content_types`, `max_data_body_bytes` (0 or at least 65536)
  and `over_data_limit` (`refuse` or `allow`), which used to be stored and
  then replaced by the global value at run time. A stored `defense_config`
  with one unreadable field now keeps every other field and logs the field's
  name. It used to reset every setting of the host to the default, switching
  all of its detectors back on. Keys `defense_config` does not know are still
  ignored, in API writes and stored rows alike, and are now logged at WARN by
  name.
