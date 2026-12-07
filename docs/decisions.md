# Decisions

- **The system browser, never an embedded webview.** Google blocks embedded user agents, and an embedded view lets the app read the password. iOS and macOS use `ASWebAuthenticationSession`; Android uses Custom Tabs; desktop uses the system browser plus a `127.0.0.1` loopback listener.
- **PKCE, `state` and `nonce` are mandatory where the provider supports them.** `state` proves continuity, PKCE proves possession of the code, `nonce` binds an ID token to the request. Apple skips PKCE because its native flow does not offer it; it keeps `state` and `nonce`.
- **A broker for confidential clients.** GitHub and Apple's authorization-code exchange need a client secret. `tools/broker` is the reference; the app sends the code, never the secret.
- **Two cores, one contract.** The Rust and TSX packages implement the same states, errors and store semantics. `docs/parity.md` tracks the mapping; tests in both languages guard it.
- **A `SessionStore` trait instead of storage baked into the core.** Memory for tests, a `0600` JSON file as the portable desktop default, the OS keyring when available, and the host's Keychain/Keystore for embedded apps.
- **The host owns the launcher on mobile.** The `auth.*` host channel (`auth.authorize`, `auth.nativeSignIn`, `auth.pendingAuthorize`, `auth.store.*`) keeps platform code in `native/` and the core portable.
- **A parked-flow record survives process death.** The host seals URL, state, nonce and verifier (never tokens), so a sign-in killed by the OS can finish on the next boot without reopening a browser.
