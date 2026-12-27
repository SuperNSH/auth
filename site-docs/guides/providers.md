---
title: Providers & Broker Setup
summary: Configure Google, Apple, GitHub, Microsoft, Discord, Facebook, X, Generic OIDC, and Mock providers.
---

## Built-In Providers

`nsh-auth` knows nine providers:

- **Public PKCE clients**: `google`, `microsoft`, `discord`, `facebook`, `x`, `oidc` (`ProviderId::GenericOidc` in Rust).
- **Confidential clients**: `github` and `apple` need a server-side token broker so the client secret never ships in the app.
- **Testing**: `mock` talks to a local server.

In TSX, `mock` and `oidc` take their endpoints from `mockBaseUrl`, which defaults to `http://127.0.0.1:8755`. In Rust, `Mock` and `GenericOidc` start with empty endpoints, so set `auth_url`, `token_url` and the other URL fields on `AuthConfig`.

## Redirect URIs

- **Custom scheme** (`com.example.app://callback`): mobile hosts, or an app that claims the scheme in `nsh.json` `schemes`.
- **Loopback** (`http://127.0.0.1:<port>/callback`): desktop. Your app or host runs the listener.
- **HTTPS**: web. The redirect page hands the URL back to the app, which calls `auth.handleRedirect(url)`.

In Rust, `authorize_request` reports which kind you configured as a `RedirectKind`.

## Google

Google has a different redirect rule for each platform. Create one client per platform in the Google Cloud console.

| Platform | Client type | Redirect |
|---|---|---|
| iOS | iOS | The client ID reversed: `com.googleusercontent.apps.<id>:/oauth2redirect`. Claim that scheme in `nsh.json`. |
| Android | Android | None. Google blocks custom-scheme and loopback redirects. Use Google's native sign-in through an embedding host. |
| macOS, Windows, Linux | Desktop app | `http://127.0.0.1:<port>/callback`. Your app or host runs the listener. |
| Web | Web application | An `https` URI, registered exactly. This client type has a secret, which must stay on a server. |

See Google's [guide for mobile and desktop apps](https://developers.google.com/identity/protocols/oauth2/native-app).

## Using a Broker

GitHub and Apple exchange the code through your broker. In TSX, `brokerUrl` is the base URL and the client adds `/token`. In Rust, `broker_url` is the full URL the client posts to.

```tsx
import { createAuth } from "nsh-auth";

export const auth = createAuth({
  clientId: "your-github-client-id",
  redirectUri: "com.example.app://callback",
  brokerUrl: "https://auth.example.com",
});
```

```rust
use nsh_auth::{AuthConfig, ProviderId};

pub fn github_config() -> AuthConfig {
    let mut config = AuthConfig::for_provider(ProviderId::Github)
        .client_id("your-github-client-id")
        .redirect_uri("com.example.app://callback");
    config.broker_url = Some("https://auth.example.com/token".to_owned());
    config
}
```

The two clients expect different brokers:

- **TSX** posts `provider`, `code`, `redirectUri` and, with PKCE, `codeVerifier` to `/token`, and reads `accessToken` from the reply. It also posts `refreshToken` to `/token` to refresh, and `token` to `/revoke` to sign out.
- **Rust** posts `provider`, `grant_type`, `code`, `redirect_uri`, `client_id` and, with PKCE, `code_verifier`, and reads `access_token` from the reply.

The reference broker in `tools/broker` of the `SuperNSH/auth` repository works with the Rust client only. It handles the GitHub code exchange, with no refresh or revoke. For TSX, write a broker that matches the first item.
