# dcr-facade

`dcr-facade` is a small HTTP facade for applications that expect OAuth 2.0 Dynamic Client Registration (DCR), but need to work with an authentication service that does not support DCR.

Instead of requiring the upstream authorization server to dynamically register a client, this project:

- accepts DCR requests from the application
- returns a fixed, pre-registered client ID
- exposes resource metadata and authorization server metadata for the proxied resource
- forwards OAuth authorization and token requests with minimal rewriting
- proxies the protected resource while rewriting upstream Bearer challenge metadata as needed

The design goal is minimalism: keep the implementation small, preserve upstream behavior whenever possible, and only rewrite what is necessary to make DCR-based clients work.

## When to use it

Use `dcr-facade` when all of the following are true:

- your client application expects a DCR-capable resource or authorization server
- your real authorization service does not provide DCR
- you already have a pre-registered public client
- you want the client to talk to a DCR-compatible surface without changing the upstream service

In practice, the facade handles DCR requests and maps them to a pre-registered client, while continuing to pass through upstream OAuth endpoints and resource paths as much as possible.

## How it works

For a client-facing resource URL such as:

```text
http://localhost:8080/agents/tenants/72f988bf-86f1-41af-91ab-2d7cd011db47/servers/mcp_MeServer
```

the facade serves:

- protected resource metadata at `/.well-known/oauth-protected-resource/...`
- authorization server metadata at `/.well-known/oauth-authorization-server/oauth/...`
- a DCR endpoint at `/oauth/register/...`
- optional facade-owned authorize and token endpoints when request rewriting is required
- the upstream resource itself under the same path

By default, the facade prefers passthrough behavior:

- if `--strip-resource` is not enabled
- and `--redirect-uri` is not set

then the advertised `authorization_endpoint` and `token_endpoint` stay pointed at the upstream server, which avoids an extra redirect hop.

## Running locally

```bash
cargo run -- \
  https://agent365.svc.cloud.microsoft \
  --client-id aebc6443-996d-45c2-90f0-388ff96faa56 \
  --listen-port 8080
```

Arguments:

- the positional `upstream-origin` is the upstream origin
- `--client-id` is the pre-registered public client ID returned from DCR

With the example above, clients can use resource URLs under:

```text
http://localhost:8080/...
```

## CLI parameters

To view the generated CLI help:

```bash
cargo run -- --help
```

| Parameter | Required | Default | Description |
| --- | --- | --- | --- |
| `upstream-origin` | Yes | None | Upstream origin such as `https://upstream.example.com`. The request path is preserved and forwarded to this origin. |
| `--client-id` | Yes | None | Pre-registered public client ID to return from the DCR response. |
| `--public-origin` | No | Derived from the incoming request | Public origin advertised by the facade, for example `https://thisserver.example.com`. Prefer this in production. |
| `--trust-forwarded-headers` | No | Disabled | Trust `Forwarded` and `X-Forwarded-*` headers when deriving the public origin. Only enable behind a proxy that sanitizes these headers. |
| `--oidc-config-url` | No | Auto-discovered | Overrides the upstream OIDC discovery URL. |
| `--redirect-uri` | No | Client-provided value is preserved | Overrides `redirect_uri` and `redirect_uris` used by `/register`, `/authorize`, and `/token`. |
| `--strip-resource` | No | Disabled | Compatibility mode for OAuth servers that require `scope` instead of `resource`. Removes the `resource` parameter and, if `scope` is missing, derives a default `scope` from upstream resource metadata `scopes_supported`. |
| `--listen-host` | No | `0.0.0.0` | Bind address for the facade server. |
| `--listen-port` | No | `80` | Bind port for the facade server. |
| `--auth-timeout` | No | `10` | Timeout in seconds for auth-related upstream requests such as discovery and token exchange. |
| `--insecure` | No | Disabled | Disables TLS certificate verification for upstream discovery and proxying. Intended for testing only. |
| `--log-level` | No | `INFO` | Log level. Supported values: `DEBUG`, `INFO`, `WARNING`, `ERROR`. |

## Docker

Published image:

```text
yingeli/dcr-facade:latest
```

Build the image:

```bash
docker build -t dcr-facade .
```

Run the container:

```bash
docker run --rm -p 8080:8080 yingeli/dcr-facade:latest \
  https://agent365.svc.cloud.microsoft \
  --client-id aebc6443-996d-45c2-90f0-388ff96faa56
```

Inside the container, the entrypoint defaults `--listen-port` to `8080` if you do not provide one explicitly.

If you want the host to listen on port `80`, map host port `80` to container port `8080`:

```bash
docker run --rm -p 80:8080 yingeli/dcr-facade:latest \
  https://agent365.svc.cloud.microsoft \
  --client-id aebc6443-996d-45c2-90f0-388ff96faa56
```

To enable resource-to-scope compatibility mode in Docker:

```bash
docker run --rm -p 8080:8080 yingeli/dcr-facade:latest \
  https://agent365.svc.cloud.microsoft \
  --client-id aebc6443-996d-45c2-90f0-388ff96faa56 \
  --strip-resource
```

## Notes on behavior

- `dcr-facade` does not create clients upstream. It always maps DCR responses to the configured pre-registered client.
- Discovery URLs returned by upstream are trusted as part of the configured upstream trust boundary. Use this facade only with trusted upstream origins.
- By default, it tries to preserve the upstream `authorization_endpoint` and `token_endpoint` unchanged.
- If `--public-origin` is not set, direct requests derive the facade origin from `Host` as `http://{Host}`. Forwarded origin headers are rejected unless `--trust-forwarded-headers` is enabled.
- `--redirect-uri` is only needed when you want the facade to force a specific redirect URI.
- `--strip-resource` is only needed for compatibility with authorization servers that do not accept `resource` and expect `scope`.

## Development

Run the test suite:

```bash
cargo test
```

Related architecture notes:

- [ARCHITECTURE.md](ARCHITECTURE.md)
