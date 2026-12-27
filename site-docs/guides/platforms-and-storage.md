---
title: Platforms & Keyring Storage
summary: How sign-in opens the browser and where sessions are stored.
---

## Opening the Browser

Sign-in never uses an embedded webview.

The TSX package opens the browser itself. When a native host embeds the app, the host runs the flow, for example with `ASWebAuthenticationSession` on iOS and macOS or Custom Tabs on Android. Without a host it calls `openUrl`.

The Rust crate builds the authorize URL and runs the token exchange. Your app or host opens the URL and catches the redirect.

On the web, the page at your redirect URI has to pass the URL back to the app, which calls `auth.handleRedirect(url)`.

## Session Storage

In TSX, the `storage` option of `createAuth` picks the store:

- `"auto"` (default): the host's store when a host is present, otherwise memory.
- `"host"`: always the host's store.
- `"memory"`: lost when the app closes.

In Rust, pass any `SessionStore` to `Auth::new`:

- `KeyringStore` from `nsh-auth-keyring`: the macOS Keychain, Windows Credential Manager, or Linux Secret Service.
- `JsonFileStore`: a local file, for development tools and CLI apps.
- `MemoryStore`: lost when the app closes.

## Expiry and Refresh

Refresh is not automatic. Call `refresh` when you need a new token. A session counts as expired 60 seconds before its expiry time (`EXPIRY_TOLERANCE_MS`). In TSX, a stored session that has expired is removed at launch, even if it has a refresh token, so the user signs in again.

`Session` hides tokens in its Rust `Debug` output.
