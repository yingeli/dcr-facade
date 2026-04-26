# dcr-facade Current Design

This document describes how the current Rust implementation works. It is not a target architecture or a general OAuth specification. If another document disagrees with the code, the code is authoritative.

## 1. Design Goals

The implementation follows three principles:

- Minimal surface: implement only what is needed to expose a DCR-compatible facade in front of an OAuth/OIDC-protected HTTP resource.
- Passthrough by default: preserve client parameters, upstream metadata, headers, status codes, and bodies unless the facade must expose its own public URLs or apply an explicit compatibility rewrite.
- Stateless single upstream: one process serves one `upstream-origin`; there is no database, Redis, local persistence, session store, or discovery cache.

## 2. Scope

Implemented behavior:

- Path-scoped protected resource metadata.
- Path-scoped authorization server metadata.
- Synthetic Dynamic Client Registration endpoint.
- Minimal authorization request query rewrite and `302` redirect.
- Minimal token request query/form rewrite and server-to-server forwarding.
- Data-plane HTTP proxying.
- Upstream `401 WWW-Authenticate` Bearer challenge `resource_metadata` rewrite.

Explicitly out of scope:

- Acting as an OAuth client to the upstream IdP.
- Hosting OAuth callbacks.
- Persisting DCR registration state.
- Caching discovery results.
- Validating access tokens.
- Token exchange, token swap, or OBO flows.
- Full browser-login reverse proxy behavior.
- Serving multiple upstream origins from one process.

## 3. Runtime Model

`dcr-facade` is a standalone HTTP service. TLS is expected to terminate at an ingress, load balancer, or reverse proxy. The binary itself listens for plain HTTP.

One process serves exactly one upstream origin. The positional `upstream-origin` must be a bare origin such as:

```text
https://agent365.svc.cloud.microsoft
```

It must not include a path, query, or fragment. The upstream resource path is always taken from the incoming request path.

The service is stateless. Metadata, authorize, and token requests perform path-scoped discovery when needed. Repeated requests for the same path repeat discovery.

## 4. Modules

| File | Responsibility |
| --- | --- |
| `src/main.rs` | Process entrypoint, CLI parsing, config creation, tracing, HTTP server startup. |
| `src/lib.rs` | Public crate exports. |
| `src/cli.rs` | CLI argument definitions. |
| `src/config.rs` | Runtime config normalization and validation. |
| `src/state.rs` | `AppState` and reqwest client construction. |
| `src/router.rs` | HTTP route registration. |
| `src/origin.rs` | Public origin derivation. |
| `src/path.rs` | Path-scoped resource path parsing and normalization. |
| `src/discovery.rs` | Upstream resource metadata/OIDC discovery and `WWW-Authenticate` parsing. |
| `src/oauth.rs` | OAuth query/form item rewriting helpers. |
| `src/proxy.rs` | Header copying, hop-by-hop filtering, and `WWW-Authenticate` rewriting. |
| `src/handlers/metadata.rs` | Protected resource and authorization server metadata endpoints. |
| `src/handlers/register.rs` | Synthetic DCR registration endpoint. |
| `src/handlers/authorize.rs` | Facade authorization redirect endpoint. |
| `src/handlers/token.rs` | Facade token forwarding endpoint. |
| `src/handlers/resource.rs` | Data-plane resource proxy. |
| `tests/integration.rs` | End-to-end behavior tests. |

Handlers own request/response flow. Discovery, origin, path, OAuth, and proxy logic are small helpers with unit tests.

## 5. Configuration

`AppConfig` contains:

- `upstream_origin`: the real upstream origin.
- `public_origin_override`: optional explicit public facade origin.
- `trust_forwarded_headers`: whether `Forwarded` and `X-Forwarded-*` may be used to derive the public origin. Disabled by default.
- `client_id`: fixed public OAuth/OIDC client ID returned by DCR.
- `redirect_uri_override`: optional redirect URI override for register, authorize, and token requests.
- `resource_scope_compat`: compatibility mode that strips `resource` and, for form/body authorization parameters, may default `scope` from upstream `scopes_supported`.
- `oidc_config_uri_override`: optional upstream OIDC configuration URL override.
- `listen_host` / `listen_port`: bind address.
- `auth_timeout`: timeout for auth-side upstream requests.
- `verify_tls`: upstream TLS verification flag.
- `log_level`: default tracing level.

CLI arguments:

- `upstream-origin`
- `--public-origin`
- `--trust-forwarded-headers`
- `--client-id`
- `--oidc-config-url`
- `--redirect-uri`
- `--strip-resource`
- `--listen-host`
- `--listen-port`
- `--auth-timeout`
- `--insecure`
- `--log-level`

Validation rules:

- `upstream-origin` and `--public-origin` must be absolute origins with a host, no query, no fragment, and no path except empty or `/`.
- `--redirect-uri` and `--oidc-config-url` must be absolute URIs without fragments.
- `--auth-timeout` must be finite and greater than or equal to zero.

## 6. HTTP Clients

`AppState` owns two `reqwest::Client` instances:

- `discovery_client`: used for resource metadata and authorization server metadata discovery. It follows redirects and uses `auth_timeout` per request.
- `upstream_client`: used for token forwarding and data-plane proxying. It does not follow redirects. Token forwarding applies `auth_timeout`; data-plane proxying does not set an extra timeout.

Both clients honor `verify_tls`.

## 7. Routes

Metadata routes:

- `GET /.well-known/oauth-protected-resource`
- `GET /.well-known/oauth-protected-resource/`
- `GET /.well-known/oauth-protected-resource/{*public_path}`
- `GET /.well-known/oauth-authorization-server/oauth`
- `GET /.well-known/oauth-authorization-server/oauth/`
- `GET /.well-known/oauth-authorization-server/oauth/{*public_path}`

OAuth control-plane routes:

- `GET /oauth/authorize`
- `GET /oauth/authorize/`
- `GET /oauth/authorize/{*public_path}`
- `POST /oauth/token`
- `POST /oauth/token/`
- `POST /oauth/token/{*public_path}`
- `POST /oauth/register`
- `POST /oauth/register/`
- `POST /oauth/register/{*public_path}`

Data-plane routes:

- `ANY /`
- `ANY /{*public_path}`

Root paths are valid. They map to `PublicResourcePath::root()` rather than returning a path-required error.

## 8. Path Model

`PublicResourcePath` represents the client-facing resource path suffix, for example `""`, `/agents/demo`, or `/agents/tenants/.../servers/...`.

Rules:

- Empty strings and strings made only of `/` normalize to root path `""`.
- Non-empty paths have at least one leading slash.
- Paths are not URL-decoded.
- Percent-encoding such as `%20` is preserved.
- Existing multiple leading slashes are preserved.

This keeps path handling as close to passthrough as possible.

## 9. Public Origin Derivation

The facade needs a public origin whenever it emits facade-owned URLs.

Decision order:

1. If `--public-origin` is configured, use it.
2. If `--trust-forwarded-headers` is disabled:
   - reject requests that contain `Forwarded` or `X-Forwarded-*` origin hints;
   - otherwise derive `http://{Host}`.
3. If `--trust-forwarded-headers` is enabled:
   - prefer standard `Forwarded` `proto=` and `host=`;
   - then use `X-Forwarded-Proto`, `X-Forwarded-Host`, and `X-Forwarded-Port`;
   - fall back to `Host` for host;
   - fall back to `http` only when there are no forwarded hints at all.

`Forwarded` parsing reads the first non-empty element, supports quoted values, and handles escaped quotes. `X-Forwarded-Port` is appended only when the host lacks an explicit port and the port is not the default for the scheme.

If forwarded headers are present but not trusted, the response is `400 invalid_request`. In production, prefer `--public-origin` unless forwarded headers are sanitized by a trusted proxy.

## 10. Discovery

For a public path `P`, the upstream resource URL is:

```text
upstream-origin + P
```

Discovery flow:

1. `GET` the upstream resource URL.
2. Try to extract `resource_metadata` from Bearer `WWW-Authenticate` challenges.
3. If absent, derive the default resource metadata URL:
   - root path: `{origin}/.well-known/oauth-protected-resource`
   - non-root path: `{origin}/.well-known/oauth-protected-resource{path}`
4. Fetch resource metadata JSON.
5. Read `authorization_servers[0]`.
6. Resolve authorization server metadata:
   - use `--oidc-config-url` if configured;
   - otherwise try OAuth Authorization Server Metadata first;
   - then fall back to OIDC `/.well-known/openid-configuration`.
7. Read `authorization_endpoint` and `token_endpoint`.

Discovery requests send:

```text
Accept: application/json, text/plain;q=0.8, */*;q=0.1
```

They follow redirects and use `auth_timeout`. Discovery is not cached.

## 11. `WWW-Authenticate` Handling

The parser supports:

- multiple `WWW-Authenticate` headers;
- multiple challenges in one header;
- quoted strings;
- case-insensitive parameter names;
- whitespace around `=`;
- bare `Bearer` challenges.

When rewriting Bearer challenges:

- existing `resource_metadata` is replaced;
- missing `resource_metadata` is appended;
- if upstream has no Bearer challenge, the facade appends `Bearer resource_metadata="..."`.

The resulting metadata URL always points back to the facade:

```text
{public-origin}/.well-known/oauth-protected-resource{public_path}
```

## 12. OAuth Parameter Rewriting

OAuth helpers operate on ordered `(key, value)` pairs rather than maps. This preserves order and duplicate keys.

Authorization request rewriting:

- Replaces existing `redirect_uri` when `--redirect-uri` is configured.
- Appends `redirect_uri` when it is missing and `--redirect-uri` is configured.
- Removes `resource` when `--strip-resource` is enabled.
- Appends default `scope` from upstream `scopes_supported` when `--strip-resource` is enabled and no `scope` is present.

Token form body rewriting:

- Replaces existing `redirect_uri` when `--redirect-uri` is configured.
- Does not inject `redirect_uri` when it is missing.
- Removes `resource` when `--strip-resource` is enabled.
- Appends default `scope` from upstream `scopes_supported` when `--strip-resource` is enabled and no `scope` is present.

Token query rewriting is more conservative:

- Replaces existing query `redirect_uri` when `--redirect-uri` is configured.
- Removes existing query `resource` when `--strip-resource` is enabled.
- Does not inject default `scope` into the query.

`merge_query_items_into_url()` preserves any query already present on the target URL, then appends the new ordered items.

## 13. Metadata Endpoints

### Protected Resource Metadata

`GET /.well-known/oauth-protected-resource{public_path}`:

1. Extract `public_path`.
2. Resolve `public-origin`.
3. Discover upstream metadata for the same path.
4. Use upstream resource metadata as the base object.
5. Override:
   - `resource = {public-origin}{public_path}`
   - `authorization_servers = ["{public-origin}/oauth{public_path}"]`
6. Preserve other upstream fields.

### Authorization Server Metadata

`GET /.well-known/oauth-authorization-server/oauth{public_path}`:

1. Extract `public_path`.
2. Resolve `public-origin`.
3. Discover upstream metadata for the same path.
4. Use upstream authorization server metadata as the base object.
5. Always override:
   - `registration_endpoint = {public-origin}/oauth/register{public_path}`
6. Override `authorization_endpoint` with the facade endpoint only when `--redirect-uri` or `--strip-resource` requires request rewriting.
7. Override `token_endpoint` with the facade endpoint only when `--redirect-uri` or `--strip-resource` requires request rewriting.
8. Preserve `token_endpoint_auth_methods_supported` and other upstream fields.

## 14. Register Endpoint

`POST /oauth/register{public_path}` is synthetic. It does not call upstream and does not perform discovery.

Behavior:

1. Read at most `1 MiB` of JSON request body.
2. Require a JSON object.
3. Remove server-generated fields:
   - `client_secret`
   - `client_secret_expires_at`
   - `client_id_issued_at`
   - `registration_access_token`
   - `registration_client_uri`
4. Insert the configured `client_id`.
5. Preserve client-supplied `token_endpoint_auth_method`.
6. If `--redirect-uri` is configured, replace `redirect_uris` with a single-item array.
7. Return `201 Created`.

Invalid JSON, non-object JSON, and oversized bodies return `400 invalid_client_metadata`.

## 15. Authorize Endpoint

`GET /oauth/authorize{public_path}?...` is a minimal redirector, not a browser reverse proxy.

Behavior:

1. Extract `public_path`.
2. Discover the upstream authorization endpoint for that path.
3. Parse the client query into ordered items.
4. Apply authorization request rewriting.
5. Append the rewritten query to the upstream authorization endpoint.
6. Return `302 Found` with `Location`.

This endpoint is advertised only when `--redirect-uri` or `--strip-resource` makes rewriting necessary. Otherwise authorization server metadata points directly at the upstream authorization endpoint.

## 16. Token Endpoint

`POST /oauth/token{public_path}` forwards to the discovered upstream token endpoint.

Target URL construction:

- Start with upstream `token_endpoint`.
- Preserve any query already present there.
- Append the client request query after conservative token query rewriting.

Request headers pass through `copy_request_headers()`, which removes hop-by-hop headers and preserves other headers. `Authorization` is not special-cased for token requests.

Form body handling:

- If `Content-Type` starts with `application/x-www-form-urlencoded` and either `--redirect-uri` or `--strip-resource` is active, the body is buffered up to `1 MiB`, parsed, rewritten, and sent as a form body.
- If no rewrite is needed, or the body is not form-encoded, the body streams through without buffering and without the `1 MiB` control-plane limit.

Upstream token responses preserve status, stream the body, and copy non-hop-by-hop headers. The token handler does not rewrite response JSON, `Location`, or `WWW-Authenticate`.

## 17. Resource Proxy

`ANY /` and `ANY /{public_path}` are the data plane.

Target URL construction:

```text
upstream-origin + public_path + original_query
```

The path is not decoded or re-encoded. The original query string is appended directly.

Authorization handling:

- Bearer tokens are extracted and reinserted as `Authorization: Bearer <token>`.
- Non-Bearer `Authorization` headers pass through.
- Tokens are not validated by the facade.

Body handling:

- `GET`, `HEAD`, and known-empty bodies are sent without a body.
- Other request bodies stream to upstream.

Response handling:

- Non-`401` responses preserve status, headers except hop-by-hop headers, and body.
- `401 Unauthorized` responses also rewrite or append Bearer `WWW-Authenticate resource_metadata` so clients discover facade metadata.

## 18. Header Copying

Request hop-by-hop headers removed by default:

- `connection`
- `content-length`
- `host`
- `keep-alive`
- `proxy-authenticate`
- `proxy-authorization`
- `proxy-connection`
- `te`
- `trailer`
- `transfer-encoding`
- `upgrade`

Response hop-by-hop headers removed by default:

- `connection`
- `keep-alive`
- `proxy-authenticate`
- `proxy-authorization`
- `proxy-connection`
- `te`
- `trailer`
- `transfer-encoding`
- `upgrade`

Headers named by a `Connection` header are also removed. Response `content-length` is preserved when it is not hop-by-hop for that response.

## 19. Error Mapping

Internal errors are converted to JSON responses:

| Error | Status | JSON `error` |
| --- | --- | --- |
| Invalid client metadata | `400` | `invalid_client_metadata` |
| Invalid upstream metadata | `502` | `invalid_upstream_metadata` |
| Upstream unreachable | `502` | `upstream_unreachable` |
| Invalid config at runtime | `500` | `invalid_config` |
| Invalid request | `400` | `invalid_request` |

The JSON shape is:

```json
{
  "error": "...",
  "error_description": "..."
}
```

## 20. Docker Runtime

The Docker image builds the release binary in a Rust builder stage and runs it in `debian:bookworm-slim` as user `appuser`.

The entrypoint injects `--listen-port 8080` unless the user already supplied `--listen-port` or `--listen-port=...`. The image exposes port `8080`.

## 21. Important Tradeoffs

- No discovery cache keeps the service simple but adds repeated upstream discovery latency.
- One upstream origin per process avoids routing state and wildcard upstream selection.
- Discovery URLs returned by upstream are trusted as part of the configured upstream trust boundary. Use the facade only with trusted upstream origins.
- The facade does not verify access tokens; authentication remains upstream-owned.
- By default, forwarded origin headers are rejected unless explicitly trusted.
- Token query rewriting is intentionally conservative because OAuth token parameters are expected in the form body, not in the URL query.
