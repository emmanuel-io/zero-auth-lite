---
description: >-
  Find OAuth2 and OpenID Connect provider metadata using issuer-derived discovery paths, canonical endpoint URLs, and feature-dependent capabilities.
---

# OAuth2 And OIDC Discovery

The configured absolute HTTP(S) issuer supplies the public origin for metadata
endpoint URLs. Endpoint paths come from the canonical named application routes.
The issuer path determines the two standards-defined `.well-known` discovery
paths. Request hostnames and forwarded headers cannot select the issuer.

For issuer `https://auth.example`, canonical metadata lives at:

```text
/.well-known/oauth-authorization-server
/.well-known/openid-configuration
```

For issuer `https://auth.example/oauth2`, the two standards construct their
paths differently:

```text
/.well-known/oauth-authorization-server/oauth2
/oauth2/.well-known/openid-configuration
```

For example, with issuer `https://auth.example/tenant`, an enabled token endpoint
is advertised as `https://auth.example/oauth2/token`: `/oauth2/token` is the
canonical endpoint route, independently of the `/tenant` issuer path.

Metadata advertises only enabled grants and implemented client authentication
methods. PKCE advertises only `S256`; password, implicit, and hybrid flows are
not advertised. OIDC discovery requires `jwks_uri`. Discovery, access tokens,
ID tokens, and introspection use the exact same issuer.

When MCP dynamic registration is enabled, OAuth authorization server metadata
includes `registration_endpoint` on the configured issuer origin. The public
registration flow supports `none` for token endpoint authentication. The
separate OpenID Connect discovery document describes identity features.

## Authorization response issuer

The issuer is an exact string. For example, `https://Auth.Example:443/tenant/%7e/`
retains its hostname case, explicit port, percent encoding and trailing slash
in both discovery documents, token claims, active access-token introspection
and authorization responses. The server decodes the path for HTTP routing
while preserving the configured identifier.

When authorization code is enabled with HTTPS, both discovery documents
publish `authorization_response_iss_parameter_supported: true`. Every
successful or error response to a validated callback includes one `iss`.
HTTP development issuers omit the flag and the callback parameter. The flag
is also absent when authorization code is disabled.

A client that uses several authorization servers can receive a response from
the wrong server. Before starting authorization, record the expected issuer
with the state and PKCE verifier. Decode the callback parameters once and
compare `iss` with that saved string. Reject a missing, repeated or different
issuer when support was advertised. Perform this check before exchanging a
code or acting on an error. [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)

The token endpoint advertises `none` only while an enabled grant accepts public
clients. ZeroAuthLite does not implement JWT-based client authentication, so it
does not publish client-authentication signing algorithms. OAuth scopes are
registered per client and therefore are not exposed as a misleading exhaustive
`scopes_supported` list in OAuth2 metadata. The separate OIDC discovery
document publishes the fixed scopes implemented by the OIDC layer.
Both OAuth2 and OIDC metadata publish the same implemented token endpoint
authentication methods.

When every grant is disabled but JWKS remains enabled, OAuth2 metadata and the
JWKS endpoint remain available while token, revocation, and introspection URLs
are omitted. Their HTTP routes are not mounted in that configuration.

ZeroAuthLite publishes Ed25519/OKP verification keys. Every key has a unique
`kid`, JWT headers reference a published key, private key material is never
published, and retained verification keys remain available during rotation.

This is an implemented, internally tested protocol subset. No external OAuth2
or OpenID Connect conformance suite has been recorded, and the project does
not claim certification.
