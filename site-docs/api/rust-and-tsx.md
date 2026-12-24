---
title: Rust & TSX API
summary: Complete export summary for nsh-auth v0.3.0 and nsh-auth/testing.
---

## Rust Exports (`nsh_auth`)

- **Core handle**: `Auth` with reactive signals `session`, `user`, `status`, and `error`.
- **Methods**: `Auth::new`, `register`, `authorize_request`, `complete`, `refresh`, `sign_out`, `restore`.
- **Configuration & types**: `AuthConfig`, `ProviderId`, `AuthorizeRequest`, `RedirectKind`, `Session`, `UserInfo`, `AuthStatus`, `AuthError` (`is_retryable()`).
- **Traits & stores**: `SessionStore`, `MemoryStore`, `JsonFileStore`, `Clock`, `SystemClock`, `Http`, `ReqwestHttp`, `IdTokenChecks`.

## TSX Exports (`"nsh-auth"` & `"nsh-auth/testing"`)

- **`"nsh-auth"`**: `createAuth(config)`, `AuthError`, `MemoryStore`, `DEFAULT_MOCK_BASE_URL`, `providerConfig(id, mockBaseUrl?)`.
- **`Auth` handle**: `session`, `user`, `status`, `error`, `signIn(provider)`, `signInNative(provider, opts?)`, `handleRedirect(url)`, `refresh()`, `signOut()`.
- **`"nsh-auth/testing"`**: `base64urlEncode`, `Jwk`, `PendingAuthorize`.
