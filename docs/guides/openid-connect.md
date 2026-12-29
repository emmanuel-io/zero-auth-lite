---
description: >-
  Understand the OpenID Connect provider scope: ID token validation, nonce, JWKS, discovery, UserInfo, and how login identity differs from API access.
---

# OpenID Connect

OAuth2 grants access. It does not by itself define a standard login identity.
OpenID Connect adds identity semantics on top of the authorization code flow.

## ID Tokens

An ID token is a signed statement from the issuer to the OAuth2 client about
the authenticated user. Important claims include issuer (`iss`), subject
(`sub`), audience (`aud`), issue time, and expiry.

The client validates the signature, issuer, audience, and expiry. An ID token
is not an API access token and should not be sent to resource endpoints as one.
ZeroAuthLite issues one only when `openid` was granted. It preserves `nonce`,
uses the configured issuer and client audience, and includes a `kid` that
resolves in JWKS.

A [resource-bound authorization](oauth2-resources.md) may request `openid`
when the client, resource and assignment all allow it. The ID token still
names the client in `aud`. The access token names the external API. The
client may use the ID token for login. The external API should use the
access token's verified subject and organization for authorization.

## UserInfo

UserInfo returns current identity claims for the subject represented by a valid
access token. It is useful when the client needs claims after the original ID
token was issued. The endpoint must still validate token, session, client, and
identity state.

Within each UserInfo request, bearer validation passes its resolved identity
directly to claim selection. This avoids loading the same user and email twice;
identity data is not cached across requests, so later requests still check
current token, session, client, and account state.

Both GET and POST require Bearer authentication and the `openid` scope.
`openid` always permits `sub`; `profile` permits name claims; and `email`
permits `email` and `email_verified`. Unavailable or unauthorized optional
claims are omitted rather than returned as `null`.

UserInfo accepts only an access token for the configured default audience.
An external API token returns `401 invalid_token` even with `openid`. A
client that requires UserInfo must use a separate default-audience client
and authorization. This limits interoperability with clients that expect
one access token to work at both endpoints.

## JWKS

The JWKS endpoint publishes public verification keys. Clients select a key by
key ID and verify signatures without receiving the private signing key. During
rotation, old public keys may need to remain published until all tokens signed
with them expire.

## Discovery

OIDC discovery publishes issuer metadata, endpoint URLs, supported response
types, token endpoint authentication methods, claims, and signing algorithms.
The issuer in discovery must exactly match the issuer in ID tokens and the
issuer expected by clients. `claims_supported` lists claims that the provider
can emit across ID tokens and UserInfo; it does not mean that every claim is
present in every response. Protocol claims such as `auth_time` and optional
`nonce` belong to ID tokens, while `profile` and `email` control the optional
identity claims.

## ZeroAuthLite Behavior

`OAuth2Settings` enables OIDC and JWKS by default. OIDC also requires both the
authorization-code grant and JWKS publication to remain enabled. The explicit
`OAuth2Settings.disabled()` configuration turns off every OAuth2 and OIDC
protocol feature. With the defaults, the canonical application exposes:

- the issuer-derived `/.well-known/openid-configuration`;
- `/oauth2/jwks.json`;
- GET and POST `/oauth2/userinfo`;
- ID-token issuance when `openid` is granted.

Mounting a router does not make disabled features active. Settings remain the
source of truth for protocol behavior.

ZeroAuthLite implements a limited OIDC subset: authorization-code responses,
public subjects, Ed25519/OKP signing keys, and the `openid`, `profile`, and `email`
scopes. It does not implement implicit or hybrid response types and does not
claim OAuth2 or OpenID Connect certification or independent security auditing.
