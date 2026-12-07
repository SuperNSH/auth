#!/usr/bin/env bash

set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
LAST_STEP="(startup)"
LOG="$(mktemp)"
trap 'echo "SMOKE GATE FAILED [$LAST_STEP]" >&2' ERR
trap 'rm -f "$LOG"' EXIT

banner() {
    LAST_STEP="$1"
    printf '\n==> %s\n' "$1"
}

die() {
    echo "SMOKE GATE FAILED [$LAST_STEP]: $*" >&2
    exit 1
}

cd "$ROOT"

banner "a/11 cargo fmt (repo root)"
cargo fmt --all -- --check

banner "b/11 cargo clippy -D warnings (nsh-auth and nsh-auth-keyring)"
cargo clippy -p nsh-auth -p nsh-auth-keyring --all-targets -- -D warnings

banner "c/11 cargo test (nsh-auth and nsh-auth-keyring)"
cargo test -p nsh-auth -p nsh-auth-keyring --no-fail-fast

banner "d/11 TypeScript gates (examples/tsx-app)"
(
    cd "$ROOT/examples/tsx-app"
    nsh check
    if ! nsh build >"$LOG" 2>&1; then
        cat "$LOG"
        die "nsh build failed"
    fi
    warn_count="$(grep -ci warning "$LOG" || true)"
    if [ "$warn_count" -ne 0 ]; then
        cat "$LOG"
        die "nsh build emitted $warn_count warning(s)"
    fi
    nsh test
    bun test
)

banner "e/11 demo gates (examples/demo)"
(
    cd "$ROOT/examples/demo"
    nsh check
    if ! nsh build >"$LOG" 2>&1; then
        cat "$LOG"
        die "nsh build failed"
    fi
    warn_count="$(grep -ci warning "$LOG" || true)"
    if [ "$warn_count" -ne 0 ]; then
        cat "$LOG"
        die "nsh build emitted $warn_count warning(s)"
    fi
    nsh test
)

banner "f/11 mock provider suite (tools/mock-oauth)"
(
    cd "$ROOT/tools/mock-oauth"
    bun test
)

banner "g/11 broker suite (tools/broker)"
(
    cd "$ROOT/tools/broker"
    bun test
)

banner "h/11 tools suite incl. no-secrets scanner tests (tools/tests)"
(
    cd "$ROOT/tools"
    bun test
)

banner "i/11 no-secrets scan (node tools/check-no-secrets.mjs)"
(
    cd "$ROOT"
    node tools/check-no-secrets.mjs
)

banner "j/11 iOS embedding host gate (examples/host-ios: bundle + xcodebuild)"
(
    cd "$ROOT/examples/host-ios"
    bash build-gate.sh
)

banner "k/11 Android embedding host gate (examples/host-android: bundle + gradle)"
(
    export JAVA_HOME="/Applications/Android Studio.app/Contents/jbr/Contents/Home"
    export ANDROID_HOME="$HOME/Library/Android/sdk"
    cd "$ROOT/examples/host-android"
    bash build-gate.sh
)

printf '\nSMOKE GATE PASSED: all 11 steps clean.\n'
