# nsh-auth

OAuth 2.0 and OpenID Connect sign-in for [Native Shell](https://nsh.dev) apps, in Rust and in TSX. One call starts a provider login and leaves the app with `session`, `user` and `status` signals:

- Providers: Google, Facebook, Discord, GitHub, Apple, Microsoft, X, and any generic OIDC or OAuth 2.0 provider, plus a local mock.
- PKCE (S256), a random `state`, and a `nonce` for providers that mint ID tokens, on every request that supports them.
- Authorization-code exchange, ID-token signature and claim checks against the provider's JWKS, userinfo, refresh with single-flight sharing, and sign-out with token revocation.
- The browser always carries the provider's login: `ASWebAuthenticationSession` on iOS and macOS, Custom Tabs on Android, the system browser on Windows and Linux, a new tab on the web. No embedded webview.
- GitHub and Apple, whose token endpoints need a client secret, exchange only through a small broker you run. No secret is ever embedded in an app.

The flows follow [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252). `docs/threats.md` maps each risk to the code that answers it.

## Install

In a Rust app:

```sh
cargo add nsh-auth
cargo add nsh-auth-keyring   # OS-keyring session storage on desktop
```

In a TSX app:

```sh
nsh add nsh-auth
```

Needs NSH 0.11.0 or later. The TSX imports are `nsh-auth` and, for the protocol helpers used by the test suite, `nsh-auth/testing`.

## Try the demo

`examples/demo` is a per-provider sign-in screen with a session view, contact-email form and ID-token claims. Open it on the web at https://supernsh.github.io/auth/, or download a build of the latest `master`:

| Platform | Download |
|---|---|
| macOS (Apple silicon) | [nsh-auth-demo-macos-arm64.zip](https://github.com/SuperNSH/auth/releases/latest/download/nsh-auth-demo-macos-arm64.zip) |
| macOS (Intel) | [nsh-auth-demo-macos-x86_64.zip](https://github.com/SuperNSH/auth/releases/latest/download/nsh-auth-demo-macos-x86_64.zip) |
| Linux x86_64 | [nsh-auth-demo-linux-x86_64.tar.gz](https://github.com/SuperNSH/auth/releases/latest/download/nsh-auth-demo-linux-x86_64.tar.gz) |
| Linux arm64 | [nsh-auth-demo-linux-arm64.tar.gz](https://github.com/SuperNSH/auth/releases/latest/download/nsh-auth-demo-linux-arm64.tar.gz) |
| Windows x86_64 | [nsh-auth-demo-windows-x86_64.zip](https://github.com/SuperNSH/auth/releases/latest/download/nsh-auth-demo-windows-x86_64.zip) |
| Windows arm64 | [nsh-auth-demo-windows-arm64.zip](https://github.com/SuperNSH/auth/releases/latest/download/nsh-auth-demo-windows-arm64.zip) |
| iOS simulator | [nsh-auth-demo-ios-simulator.zip](https://github.com/SuperNSH/auth/releases/latest/download/nsh-auth-demo-ios-simulator.zip) |
| Android (arm64) | [nsh-auth-demo-android.apk](https://github.com/SuperNSH/auth/releases/latest/download/nsh-auth-demo-android.apk) |
| Web (static site) | [nsh-auth-demo-web.tar.gz](https://github.com/SuperNSH/auth/releases/latest/download/nsh-auth-demo-web.tar.gz) |

The demo is sandbox-only: client ids are fake and the `mock` and `oidc` providers talk to `tools/mock-oauth`. The other seven point at their real endpoints with fake ids, so a press proves the flow starts and stops there.

## Rust

```rust
use std::sync::Arc;

use nsh_auth::{Auth, AuthConfig, MemoryStore, ProviderId, ReqwestHttp, SystemClock};

let auth = Auth::new(
    AuthConfig::for_provider(ProviderId::Google)
        .client_id("your-client-id.apps.googleusercontent.com")
        .redirect_uri("com.example.app://callback"),
    Arc::new(MemoryStore::new()), // JsonFileStore or nsh-auth-keyring on desktop
    Arc::new(SystemClock),
    Arc::new(ReqwestHttp::new()?),
);

let request = auth.authorize_request(ProviderId::Google)?;
// Open request.url in the system browser; the host catches the redirect.
let session = auth.complete(ProviderId::Google, &callback_url).await?;
```

`Auth::new` takes a `SessionStore`, a `Clock` and an `Http` implementation, so a host can supply the platform's transport and secure storage. `nsh-auth-keyring` implements `SessionStore` over the macOS Keychain, Windows Credential Manager and Secret Service, with a `0600` JSON fallback when no desktop keyring answers.

## TSX

Add a path dependency in the app's `nsh.json`, or `nsh add nsh-auth` from the registry:

```json
{
  "dependencies": {
    "nsh-auth": { "path": "path/to/auth" }
  }
}
```

```tsx
import { createAuth } from "nsh-auth";

const auth = createAuth({
  clientId: "your-client-id.apps.googleusercontent.com",
  redirectUri: "com.example.app://callback",
});

auth.session(); // Signal<Session | null>
auth.status();  // Signal<"idle" | "authorizing" | "exchanging" | "authenticated" | "refreshing" | "error">

<Text role="button" onPress={() => auth.signIn("google")}>Sign in with Google</Text>
```

A host that embeds the app answers `auth.authorize`, so the whole loop finishes by itself; without one, the app opens the authorize URL and finishes through `auth.handleRedirect(url)`. `docs/tsx-api.md` covers launchers, the native SDK legs, parked flows, errors and the broker contract.

## Platform support

| Surface | Launcher | Session storage |
|---|---|---|
| iOS | `ASWebAuthenticationSession` in `examples/host-ios` | Keychain through the host |
| Android | Custom Tabs in `examples/host-android` | Keystore-backed store through the host |
| macOS | `ASWebAuthenticationSession` or the desktop loopback listener | Keychain or `nsh-auth-keyring` |
| Windows / Linux | System browser plus a `127.0.0.1` loopback listener (`examples/host-desktop`) | Credential Manager / Secret Service through `nsh-auth-keyring`, or a `0600` file |
| Web | A new tab; the redirect needs a page bridge or the paste-back box | In-memory; `Storage` is plain and never holds tokens |

The Rust crate builds the authorize URL and runs the exchange; it does not open a browser itself. The TSX package does, through `openUrl` or the embedding host.

## Layout

- `src/`: the Rust crate — provider definitions, PKCE, callback parsing, token exchange and refresh, JWKS checks, session store and the `Auth` signals.
- `tsx/`: the TypeScript package; `index.ts` is the public entry point and `testing.ts` re-exports the protocol helpers the test suite drives.
- `tests/`: Rust integration tests.
- `crates/nsh-auth-keyring/`: OS-keyring `SessionStore` for desktop.
- `examples/demo/`: the NSH demo app packaged for all nine targets.
- `examples/tsx-app/`: the TSX test harness and `nsh test` suite.
- `examples/rust-app/`: the Rust example and headless test.
- `examples/host-ios`, `examples/host-android`, `examples/host-desktop`: embedding hosts that prove the automatic loop on each platform.
- `native/`: the Swift and Kotlin host modules.
- `tools/mock-oauth`, `tools/broker`: the local provider mock and the reference token broker.

## What CI does

- **Format**: `cargo fmt --all -- --check` at the root and in `examples/rust-app`.
- **Rust** on Linux, macOS and Windows: Clippy with `-D warnings` over both crates, the Rust tests, and the Rust example.
- **Package**: `scripts/publish-crates.sh verify` and `scripts/check-nsh-add.sh`, which installs the packaged `.crate` into a fresh TSX app and checks its exports.
- **Cross-check** for iOS, the iOS simulator, Android and wasm: Clippy for each target.
- **TypeScript**: `nsh check`, `nsh build` with no warnings, `nsh test` and `bun test` in `examples/tsx-app`, plus the mock, broker and tools suites and the no-secrets scan.
- **Demo gates** and the **whole-tree smoke gate**: the demo's own `nsh test` suite and the iOS/Android embedding hosts.
- **Demo**, on `master` only (or manual dispatch with `demo: true`): the demo is packaged for macOS, Linux and Windows (x86_64 and arm64), the iOS simulator, Android and web, and the `latest` release is replaced with those nine builds.
- **Pages**, on `master` only: the demo's web build is deployed to GitHub Pages.

## Development

Nothing builds on a developer's machine. Compile, test and package in CI, and read the results with `gh run`. `cargo fmt` is the only local command the repo expects.

## Docs

| File | Contents |
|---|---|
| [docs/setup.md](docs/setup.md) | Per-provider registration, redirect URIs, broker deployment |
| [docs/providers.md](docs/providers.md) | Provider endpoints, scopes, redirect rules, quirks |
| [docs/threats.md](docs/threats.md) | Threat table: risk, surface, mitigation, code anchor |
| [docs/security-review.md](docs/security-review.md) | Security audit report |
| [docs/tsx-api.md](docs/tsx-api.md) | The complete TSX API, launchers, native legs and broker contract |
| [docs/research.md](docs/research.md) | Flow research with citations and device experiments |
| [docs/STATUS.md](docs/STATUS.md) | Build progress and what was verified how |
| [docs/evidence/](docs/evidence/) | Screenshots and logs from the device proofs |
| [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | Adapted upstream code, licenses and recorded decisions |

## License

MIT, as in [LICENSE](LICENSE).
