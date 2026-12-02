# Edge SSO Gateway

A Go reverse proxy for adding browser SSO to services that use their own backend credentials. It includes a revocation snapshot publisher and supports a same-host trusted-header mode for deployments that already use a reverse proxy with forward authentication.

## How it works

- A shared OIDC callback serves multiple application hosts. Authorization Code with PKCE and one-time handoff tickets bound to browser cookies return the user to the original host and path. Sessions are scoped to an application and host.
- The edge verifies ID tokens against cached JWKS and enforces HMAC-authenticated v2 authorization snapshots. Snapshots support deployment scopes, nested subdomains, per-host overrides and revocation. Missing or expired snapshots do not grant browser SSO. New logins and session renewal still depend on the identity provider.
- The gateway injects application-specific credentials from a local AES-256-GCM vault. Supported backends include static Bearer, Basic, cookie and header credentials or an API login that issues session cookies. Optional device-token compatibility is intended for CodexHost-style clients; it is not a generic OIDC API token verifier.

## Build and validate

Requires Go 1.26.2 or newer.

```sh
go test -race ./...
mkdir -p build
go build -o build/sso-gateway ./cmd/sso-gateway
go build -o build/sso-snapshot-publisher ./cmd/sso-snapshot-publisher
build/sso-gateway --config examples/gateway-oidc.yaml config validate
```

## Deploy

1. Adapt the [OIDC gateway example](examples/gateway-oidc.yaml), register its exact HTTPS callback with the identity provider, and terminate public HTTPS at a trusted reverse proxy. The [Nginx example](examples/nginx-edge.conf) is for OIDC; for [trusted-header mode](examples/gateway-header.yaml), the proxy must strip client-supplied identity headers and set `Remote-User` only after verifying the user.
2. Adapt [the publisher policy](examples/policy-v2.yaml) and configure the publisher against your Authelia users database. Use `sso-snapshot-publisher -h` for flags; it requires dedicated v1 and v2 state paths, a legacy application/domain, a key file and a Unix control socket. Keep its listener private. Route the issuer's `/_sso/snapshot-v2` to the publisher's `/snapshot-v2`, preserving the authentication header and disabling caching. The publisher and gateway need the same snapshot HMAC key.
3. Set `SSO_GATEWAY_MASTER_KEY` in the service environment to a securely generated base64-encoded 32-byte key, separate from the snapshot key. Use a private vault directory (`0700`) and store runtime keys with `0600` permissions. Do not commit secrets. Keep the gateway listener on loopback and do not expose protected backends around the gateway.

```sh
build/sso-gateway --vault /var/lib/edge-sso/vault credential set device1-token
build/sso-gateway --config /etc/edge-sso/gateway.yaml --vault /var/lib/edge-sso/vault app test device1
build/sso-gateway --config /etc/edge-sso/gateway.yaml --vault /var/lib/edge-sso/vault serve
```

`credential set` prompts on a terminal or reads from stdin. Use `sso-gateway --help` for credential, session and revocation commands. Validate login, logout, authorization and native clients in your own staging environment before deploying.

Released under the [MIT License](LICENSE).

## Central control plane

`sso-control-plane` aggregates private Node Admin APIs, expands enrollment presets, and can submit revocation commands to a local snapshot publisher. The nodes still enforce their own upstream and route policy and verify credentials before publication. See [example configuration](examples/control-plane.yaml).

```sh
go build ./cmd/sso-control-plane
./sso-control-plane --config /etc/sso-control-plane/config.yaml validate
./sso-control-plane --config /etc/sso-control-plane/config.yaml serve
```

The loopback UI trusts one configured identity header from its local SSO proxy. Keep the loopback boundary restricted to trusted local processes and configure the proxy to discard inbound identity headers. The separate private API listener requires its own Bearer token for `/api/v1/` and Streamable HTTP `/mcp`; keep private HTTP on loopback or an encrypted private network. For local MCP clients, `mcp-stdio` uses the same node credentials directly; treat permission to run it and read its config as management access. Token files should be mode `0600`. Do not expose the management API or the snapshot socket to the public internet.
