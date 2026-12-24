---
title: Platforms & Keyring Storage
summary: Native browser launchers, encrypted OS keyring storage, and session restoration across all 6 targets.
---

## Platform Launchers

`nsh-auth` delegates interactive sign-in to the OS system browser rather than embedded webviews:

- **iOS & macOS**: `ASWebAuthenticationSession`
- **Android**: Chrome Custom Tabs with verified App Links or custom scheme callback
- **Windows & Linux**: default system browser + ephemeral loopback listener
- **Web**: standard redirect flow handled by `auth.handleRedirect(url)`

## Session Persistence

Implement `SessionStore` or pick one of the built-in adapters:

- **`nsh-auth-keyring`**: stores encrypted tokens in macOS Keychain, Windows Credential Manager, or Linux Secret Service.
- **`JsonFileStore`**: local file storage for development tools and CLI apps.
- **`MemoryStore`**: ephemeral store for tests and web sessions.

`Session` redacts tokens in `Debug` output and uses `EXPIRY_TOLERANCE_MS = 60_000` so `auth.refresh()` runs 60 seconds before expiry.
