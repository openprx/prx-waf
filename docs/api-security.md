# API contract: OpenAPI validation and endpoint inventory

Each site can carry an **API policy**: an imported OpenAPI 3 document, a
schema mode per route, and an endpoint inventory counted from real traffic.
The rollout is the usual one for a positive security model: import the
document, observe what traffic does against it, then enforce route by route,
with every step versioned and revocable.

The admin UI page is **API Security**; the API is under `/api/api-security`.

## Modes

| Mode | What happens to a violating request |
|---|---|
| `off` | not validated |
| `observe` | a security event is logged (`action` log-only, phase `API Schema`), the request goes on |
| `enforce` | the request is refused with `403` and the event is logged |

The policy has three kinds of setting:

- `default_mode`: the mode of every documented route without an entry of its
  own (default `observe`);
- `routes`: per-route entries `{method, path, mode}` where `path` is the
  document's path template (`/v1/users/{id}`);
- `unknown_endpoint`: the mode for requests the document does not describe,
  an unknown path or a method the path does not document (default `observe`).

A site in `log_only_mode` logs an enforced violation instead of refusing it,
as for every other detector. A request on the URL allow list is counted in
the inventory and not validated.

## Rollout

1. **Import** the document (`POST /api/api-security/{host_code}/specs`,
   JSON or YAML text). Every import is stored as the site's next document
   version with its SHA-256, and the import report lists, with a JSON
   pointer each, every construct that is **not enforced** (see below).
   `POST .../specs/validate` returns the same report and stores nothing.
2. **Observe**: the first import activates the document with the default
   policy, so every documented route is validated in `observe`. Watch the
   security events (rule ids `API-SCHEMA-*`) and the inventory.
3. **Enforce** route by route: `POST .../enforce` with
   `{"routes":[{"method":"POST","path":"/v1/users","mode":"enforce"}],"reason":"..."}`.
   `POST .../modes` sets `off` and `observe` only and refuses `enforce`, so
   enforcement can be put under two-person approval: add
   `"api_schema.enforce"` to `[approvals] actions`.
4. **New document versions** are imported with `"activate": false`, checked
   in the report, and put in force with `POST .../activate`
   (`{"spec_id": N, "reason": "..."}`); the route modes carry over.
5. **Rollback**: `POST .../rollback` with a reason restores an earlier
   policy version, the document it named included (default: the version
   before the one in force). Rolling back to version 0 removes all
   validation and keeps the inventory on.

Every change is a new row of `api_policy_versions` made from the version in
force (two changes made from the same version: `409`), is applied to the
node at once, is published to cluster workers (policy kind `api_policy`),
and writes an `audit_log` row with the site, the user, the reason and the
policy. `GET .../versions` is the history.

## Violations

| Rule id | Kind | Meaning |
|---|---|---|
| `API-SCHEMA-UNKNOWN-ENDPOINT` | `unknown_endpoint` | no documented path or method matches |
| `API-SCHEMA-UNKNOWN-PARAMETER` | `unknown_parameter` | a query parameter the operation does not document |
| `API-SCHEMA-UNKNOWN-FIELD` | `unknown_field` | a body property where `additionalProperties: false` |
| `API-SCHEMA-TYPE` | `type_mismatch` | a value of the wrong JSON type (path, query, header or body) |
| `API-SCHEMA-REQUIRED` | `missing_required` | a required parameter, property or request body is missing |
| `API-SCHEMA-CONSTRAINT` | `constraint` | `enum`, `format`, bounds, lengths, `pattern`, item and property counts, `oneOf` |
| `API-SCHEMA-CONTENT-TYPE` | `content_type` | a body media type the operation does not document, or a body without one |
| `API-SCHEMA-MALFORMED` | `malformed_body` | a JSON body that does not parse |
| `API-SCHEMA-LIMIT` | `limit` | a body longer than `max_body_bytes` or nested deeper than `max_depth` |

The event detail names the route, the policy version, the mode and each
violation by location (`body.items[2].name`, `query.limit`); it never
contains the offending value. One event is written per request, with up to
eight violations.

## Supported subset of OpenAPI

Documents: **OpenAPI 3.0.x and 3.1.x**, JSON or YAML, up to
`max_spec_bytes`. Swagger 2.0 and documents without `paths` are refused.

Validated:

- **Paths** and their templates (`/users/{id}`); literal segments win over
  parameters when both match. The base path is taken from the first
  `servers` URL (server variables replaced by their defaults) unless one is
  given at import.
- **Methods**: `get`, `put`, `post`, `delete`, `options`, `head`, `patch`,
  `trace`.
- **Parameters** `in: path`, `in: query`, `in: header`, path-item and
  operation level (operation overrides), with `required` and a `schema`, in
  the default style (`simple` for path and header, `form` for query,
  `explode` honoured for arrays). Query parameters the operation does not
  document are violations.
- **Request bodies** with a JSON media type (`application/json`,
  `application/*+json`): `required` and the schema. Other documented media
  types are accepted without validating their content.
- **Schema keywords**: `type` (3.1 type lists included), `nullable` (3.0),
  `enum`, `const`, `format`, `minimum`, `maximum`, `exclusiveMinimum`,
  `exclusiveMaximum` (3.0 boolean and 3.1 number forms), `multipleOf`,
  `minLength`, `maxLength`, `pattern`, `items`, `minItems`, `maxItems`,
  `properties`, `required`, `additionalProperties` (boolean or schema),
  `minProperties`, `maxProperties`, `allOf`, `anyOf`, `oneOf`.
- **Formats checked**: `date-time`, `date`, `time`, `email`, `uuid`, `ipv4`,
  `ipv6`, `uri`, `hostname`, `int32`, `int64`, `float`, `double`, `byte`.
  `binary` and `password` are annotations.
- **`$ref`** to a JSON pointer within the same document (`#/components/...`);
  in 3.0 the siblings of a `$ref` are ignored, in 3.1 they apply.

Reported at import as **not enforced** (the construct accepts any value; it
is never silently dropped): cookie parameters, non-default parameter styles
(`deepObject`, `pipeDelimited`, ...: presence is still checked), parameters
with `content`, external or unresolvable `$ref`, schema keywords not listed
above (`not`, `if`/`then`/`else`, `uniqueItems`, `dependentSchemas`, ...),
unknown formats, tuple `items`, patterns that use look-around or
back-references, path segments that mix a parameter with text
(`/files/{name}.json`), a second path with the same shape as an earlier one,
path-level and operation-level `servers`. Never validated: `security`
requirements (authentication stays with the application) and `responses`.

## Bounds

Set in `[api_security]` (see `configs/default.toml`); the compiled document is
bounded too (at most 10 000 operations, 100 000 schema nodes, 128 levels of
schema nesting, 32 `$ref` hops).

| Setting | Default | Meaning |
|---|---|---|
| `max_body_bytes` | 1 MiB | longest JSON body validated; longer is an `API-SCHEMA-LIMIT` violation |
| `max_depth` | 32 | deepest JSON nesting validated, checked before parsing |
| `max_spec_bytes` | 4 MiB | largest document imported |
| `max_routes_per_site` | 1000 | inventory routes per site; more fold into `(other)` |
| `flush_interval_secs` | 30 | how often the inventory is written to the database |
| `inventory_all_sites` | false | count routes of sites without an API policy |

Validation runs on the request path in the same pipeline for HTTP/1.1, h2 and
HTTP/3: the header phase checks the route and the parameters, and the body is
validated once it is complete, before its last bytes are released upstream.
A body larger than one inspection window (64 KiB) has its earlier windows
forwarded as they pass the body detectors, as for every body check; the
schema verdict then refuses the request before it completes.

## Inventory

Every request of a site with an API policy (or of every site with
`inventory_all_sites`) is counted per method and route: documented routes by
their template, undocumented ones normalised (`/orders/{int}`,
`/files/{uuid}`, `{hex}`, `{token}`). Counts, first and last seen are written
every `flush_interval_secs`; undocumented routes unseen for 30 days are
pruned. `GET /api/api-security/{host_code}/inventory?hours=168` returns the
routes seen, which of them the document covers, and the documented
operations no traffic has used (`documented_unseen`).

To count a site's traffic before any document exists, store a first policy
with `POST .../modes` and `{"inventory": true}`.

## Permissions

Reads need `site_read` on the site, the inventory `site_events`, every
change `site_policy_write` ([access-control.md](access-control.md));
`POST .../enforce` is the approval action `api_schema.enforce`. A team member sees only the sites the team grants.
