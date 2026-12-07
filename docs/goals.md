# Goals

- One behavior in Rust and TSX, tested in both, so an app can mix a Rust host with a TSX UI without two auth stacks.
- No client secret in an app. GitHub and Apple's code exchange go through a broker the app owner deploys.
- The browser carries every provider login; no embedded webview.
- Every failure is coded and retryability is explicit; a call resolves once.
- Desktop tokens reach the OS keyring when one answers, and say so when the file fallback is used.
- The demo proves the loop against `tools/mock-oauth` without a real account.

Non-goals: implementing OIDC discovery for each provider at runtime, refreshing in the background without a user action, and hiding platform limits (hostless web redirects, desktop loopback squatting) behind optimistic claims.
