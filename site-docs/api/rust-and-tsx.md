---
title: Rust & TSX API
summary: Main exports of nsh-auth and nsh-auth/testing.
---

## Rust Exports (`nsh_auth`)

- **Core handle**: `Auth` with signals `session`, `user`, `status`, and `error`.
- **Methods**: `Auth::new`, `register`, `authorize_request`, `complete`, `refresh`, `sign_out`, `restore`.
- **Configuration and types**: `AuthConfig`, `ProviderId`, `AuthorizeRequest`, `RedirectKind`, `Session`, `UserInfo`, `AuthStatus`, `AuthError` (`is_retryable()`), `EXPIRY_TOLERANCE_MS`.
- **Traits and stores**: `SessionStore`, `MemoryStore`, `JsonFileStore`, `Clock`, `SystemClock`, `Http`, `HttpReply`, `BoxFuture`, `ReqwestHttp` (not on wasm).
- **ID tokens**: `claims`, `IdTokenChecks`.

## Rust Exports (`nsh_auth_keyring`)

`KeyringStore`, `Backend`, `DEFAULT_SERVICE`, `MAX_FIELD_BYTES`.

## TSX Exports (`"nsh-auth"` and `"nsh-auth/testing"`)

- **`"nsh-auth"`**: `createAuth(config)`, `AuthError`, `MemoryStore`, `DEFAULT_MOCK_BASE_URL`, `providerConfig(id, mockBaseUrl?)`.
- **Types**: `Auth`, `AuthConfig`, `AuthStatus`, `AuthErrorCode`, `ProviderConfig`, `ProviderId`, `Session`, `SessionStore`, `UserInfo`.
- **`Auth` handle**: `session`, `user`, `status`, `error`, `signIn(provider)`, `signInNative(provider, opts?)`, `handleRedirect(url)`, `refresh()`, `signOut()`.
- **`"nsh-auth/testing"`**: `base64urlEncode`, `Jwk`, `PendingAuthorize`.
