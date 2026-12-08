# Parity

Both cores implement the same public behavior. The table names the Rust type or function and its TSX counterpart.

| Behavior | Rust | TSX |
|---|---|---|
| Provider table | `ProviderId`, `AuthConfig::for_provider` | `ProviderId`, `providerConfig` |
| Authorize URL | `Auth::authorize_request` | `auth.signIn` / `buildAuthorizeUrl` |
| Callback validation | `Auth::complete` | `auth.handleRedirect` |
| Token exchange and refresh | `token::Transport` | `tokens.ts` |
| Single-flight refresh | `flight::RefreshFlight` | `auth.ts` refresh flight |
| JWKS / ID token | `jwt::verify` | `jwks.verifyIdToken` |
| Store | `SessionStore` (`MemoryStore`, `JsonFileStore`) | `SessionStore` (`MemoryStore`, `HostStore`) |
| Signals | `Auth::{session,user,status,error}` | `Auth::{session,user,status,error}` |
| Errors | `AuthError` | `AuthError` with the same codes, plus `interrupted` for a parked host flow that cannot resume |
| Sign-out revocation | `Auth::sign_out` | `auth.signOut` |

Evidence: the Rust suite in `tests/` and the TSX suite in `examples/tsx-app/tests/` cover the same named list — success, denial, wrong state, wrong nonce, expired code, refresh, single-flight, revoked refresh, sign-out, restore and the 60-second expiry margin. The TSX suite also covers the host launcher, the browser fallback and the native SDK legs, which the Rust crate leaves to the host.

The desktop test host in `examples/host-desktop` runs the Rust core end to end; the iOS and Android hosts run the TSX package through `native/`.
