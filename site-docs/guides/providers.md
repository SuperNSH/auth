---
title: Providers & Broker Setup
summary: Configure Google, Apple, GitHub, Microsoft, Discord, Facebook, X, Generic OIDC, and Mock providers.
---

## Built-In Providers

`nsh-auth` ships preconfigured endpoints and scopes for nine providers:

- **Public PKCE clients**: `google`, `microsoft`, `discord`, `facebook`, `x`, `oidc` (`GenericOidc` in Rust)
- **Confidential clients (brokered)**: `github` and `apple` require a server-side token exchange broker (`tools/broker` in the `SuperNSH/auth` repo) so client secrets are never shipped inside a native binary.
- **Testing**: `mock` connects to a local loopback OIDC server (`DEFAULT_MOCK_BASE_URL = "http://127.0.0.1:8755"`).

## Redirect URI Modes

Choose the redirect kind that matches your target platform:

- **`CustomScheme`** (`com.example.app://callback`): iOS `ASWebAuthenticationSession` and Android Custom Tabs.
- **`Loopback`** (`http://127.0.0.1:<port>/callback`): macOS, Windows, and Linux desktop apps.
- **`WebRedirect`**: browser deployments with `handleRedirect(window.location.href)`.

## Configuring a Confidential Broker

For GitHub and Apple, point the provider config at your deployed broker URL so the authorization code is exchanged server-side while PKCE still binds the native session.
