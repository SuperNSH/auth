# Brief

`nsh-auth` gives Native Shell apps one OAuth 2.0 / OpenID Connect sign-in core, in Rust and in TSX, with the same behavior:

- Provider definitions for Google, Facebook, Discord, GitHub, Apple, Microsoft, X, generic OIDC and a local mock.
- PKCE (S256), random `state`, and `nonce` where the provider mints an ID token.
- Authorize-URL building, callback parsing and validation, code exchange, refresh with single-flight, JWKS ID-token checks, userinfo, sign-out with revocation.
- A `SessionStore` seam: memory, owner-only JSON file, OS keyring, or the embedding host's secure store.
- `session`, `user`, `status` and `error` as signals in both languages.

The Rust crate builds and completes the flow; a host or the app opens the browser. The TSX package owns the launcher ladder: the embedding host, the provider's native SDK channel, the web, then `openUrl` with `handleRedirect` as the fallback.

Out of scope: being an identity provider, storing provider client secrets in an app, and embedded webviews.
