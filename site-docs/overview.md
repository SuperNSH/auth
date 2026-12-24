---
title: Overview & Installation
summary: Native-first OAuth 2.0 and OIDC sign-in with PKCE S256 across 9 providers in Rust and TSX.
---

## Why nsh-auth

`nsh-auth` implements RFC 8252 browser-based OAuth 2.0 and OpenID Connect for Native Shell apps. It enforces PKCE S256, `state` verification, `nonce` checks, and JWKS signature validation across every target.

- **Reactive session signals**: `auth.session`, `auth.user`, `auth.status`, and `auth.error` update UI screens automatically.
- **Single-flight refresh**: concurrent requests triggering token refresh share one network call and never race refresh tokens.
- **Deterministic CI testing**: use the built-in `mock` provider and `nsh-auth/testing` utilities without touching live OAuth endpoints.

## Installation

Requires NSH `>= 0.11.0`. Add `nsh-auth-keyring` alongside `nsh-auth` if you want OS keychain persistence on desktop targets.

```bash
# TSX + Rust workspace
nsh add nsh-auth

# Rust crates
cargo add nsh-auth nsh-auth-keyring
```

## Quick Start

Configure a provider, launch the system browser flow, and complete the callback:

```rust
use std::sync::Arc;
use nsh_auth::{Auth, AuthConfig, MemoryStore, ProviderId, ReqwestHttp, SystemClock};

pub async fn start_google_sign_in(callback_url: &str) -> Result<(), Box<dyn std::error::Error>> {
    let auth = Auth::new(
        AuthConfig::for_provider(ProviderId::Google)
            .client_id("your-client-id.apps.googleusercontent.com")
            .redirect_uri("com.example.app://callback"),
        Arc::new(MemoryStore::new()),
        Arc::new(SystemClock),
        Arc::new(ReqwestHttp::new()?),
    );

    let request = auth.authorize_request(ProviderId::Google)?;
    println!("Open system browser: {}", request.url);

    let session = auth.complete(ProviderId::Google, callback_url).await?;
    println!("Signed in expires_at={:?}", session.expires_at_ms);
    Ok(())
}
```
