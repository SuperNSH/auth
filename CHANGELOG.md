# Changelog

## [0.6.2] - 2026-12-31

- Require NSH 0.12.0.

## [0.6.1] - 2026-12-30

- Require NSH 0.12.0.

## [0.6.0] - 2026-12-28

- New: `nsh add nsh-auth` gives an app the system sign-in sheet and secure session storage without its own host: ASWebAuthenticationSession on iOS and macOS, Custom Tabs on Android, the system browser on Windows and Linux, and a popup with a redirect page on the web. Rust and TSX use the same names.
- New: native Apple sign-in on iOS and macOS, OpenID Connect discovery, `cancel`, `resume` and `discover`, and the settings `returnUri`, `providers`, `oidc`, `timeoutMs`, `ephemeral` and `platform`.
- New: broker routes for code, refresh and revoke for GitHub, Google and Apple, and a callback relay for providers that only redirect to https.
- **Breaking (Rust):** new `AuthStatus::Authorizing` and `AuthError::Timeout`, so an exhaustive `match` needs the new arms. `ProviderId::GenericOidc.as_str()` is `oidc`. An ID token without `exp` is rejected.
- **Changed:** sign-in fails with `timeout` after 10 minutes by default. Closing the sheet or calling `cancel` gives `access_denied` and restores the previous status.
- **Changed:** packaged apps keep sessions in secure storage instead of memory. An expired session with a refresh token is kept and refreshed on start.
- **Changed:** `signOut` clears the local session first and rejects when the provider refuses revocation. Network requests time out after 30 seconds.
- **Changed:** error codes match in Rust and TSX: `invalid_grant`, `access_denied` and `server_error`. In TSX, a token answer without `expires_in` never expires.
- A forged or repeated callback no longer consumes the pending sign-in.
- Fixed: Rust GitHub sign-in, redirect URIs with one slash, the Linux keyring fallback, Rust panics on the web, revocation for Facebook, X, Discord and Apple, several profile fields, and native Google and Facebook in the iOS host example.
- Not tested yet against a real provider account.

## [0.5.0] - 2026-12-27

- Require NSH 0.11.1.

## [0.4.0] - 2026-12-24

- Require NSH 0.11.0.
- Fix race condition in superseded sign-in TSX test.

## [0.3.0] - 2026-12-18

- Require NSH 0.10.1.

## [0.2.0] - 2026-12-09

- Require NSH 0.9.
- The Rust crate and the TSX package live at the repository root (`src/`, `tsx/`); the public imports are unchanged: `nsh-auth` and `nsh-auth/testing`.
- CI run [48341496078](https://github.com/SuperNSH/auth/actions/runs/48341496078) passed every Linux, Windows, Android and web job; with GitHub's macOS runners unavailable, the macOS and iOS jobs' commands passed locally on 2026-12-09.

## [0.1.0] - 2026-11-24

- First release on crates.io.
