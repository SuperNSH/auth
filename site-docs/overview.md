---
title: Overview & Installation
summary: Native-first OAuth 2.0 and OIDC sign-in with PKCE S256 across 9 providers in Rust and TSX.
---

## Why nsh-auth

`nsh-auth` implements RFC 8252 browser-based OAuth 2.0 and OpenID Connect for Native Shell apps. It uses PKCE S256 where the provider supports it, checks `state`, and for providers that issue ID tokens checks the `nonce` and the token signature.

- **Reactive session signals**: `auth.session`, `auth.user`, `auth.status`, and `auth.error` update screens on their own.
- **Single-flight refresh**: concurrent `refresh` calls share one network request.
- **Testing without live endpoints**: use the `mock` provider with the local server in `tools/mock-oauth`.

## Installation

The NSH version it needs is listed in the repository's `nsh.json`. Rust desktop apps can add `nsh-auth-keyring` to keep sessions in the OS keyring.

```bash
# TSX
nsh add nsh-auth

# Rust
cargo add nsh-auth nsh-auth-keyring
```

## Quick Start

This signs in with Microsoft, which accepts a custom scheme as the redirect. It works in packaged iOS, Android and macOS apps.

1. In Microsoft Entra, register an app. Add the "Mobile and desktop applications" platform with the redirect URI `com.example.app://callback`. Do not add a client secret.
2. Claim the scheme in `nsh.json`, so the browser can return to your app:

```json
{
  "schemes": ["com.example.app"]
}
```

If your `nsh.json` has a `capabilities` block, also add `"openUrl": { "schemes": ["https"] }` to it. A TSX app also needs `login.microsoftonline.com` and `graph.microsoft.com` under `capabilities.network.hosts`.

3. Put your client ID in the code:

```tsx
import { createAuth } from "nsh-auth";

const auth = createAuth({
  clientId: "your-client-id",
  redirectUri: "com.example.app://callback",
});

export async function signIn() {
  await auth.signIn("microsoft");
}
```

```rust
use std::sync::Arc;

use nsh_auth::{Auth, AuthConfig, AuthError, MemoryStore, ProviderId, ReqwestHttp, Session, SystemClock};
use nsh_core::element::{next_url_scheme_open_for, open_url};
use nsh_core::prelude::*;

pub fn microsoft_auth() -> Auth {
    Auth::new(
        AuthConfig::for_provider(ProviderId::Microsoft)
            .client_id("your-client-id")
            .redirect_uri("com.example.app://callback"),
        Arc::new(MemoryStore::new()),
        Arc::new(SystemClock),
        Arc::new(ReqwestHttp::new().expect("HTTP client")),
    )
}

pub async fn sign_in(auth: &Auth) -> Result<Session, AuthError> {
    let request = auth.authorize_request(ProviderId::Microsoft)?;
    let callback = next_url_scheme_open_for("com.example.app");
    if !open_url(request.url).await {
        return Err(AuthError::NoLauncher);
    }
    auth.complete(ProviderId::Microsoft, &callback.await).await
}
```

Run the Rust `sign_in` in a task, such as with `spawn`.

Other providers, Google included, have their own redirect rules. See [Providers & Broker Setup](/auth/latest/docs/guides/providers/).
