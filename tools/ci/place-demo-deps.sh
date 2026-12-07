#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="${RUNNER_TEMP:-$(mktemp -d)}"
NODE_MODULES="$ROOT/examples/demo/node_modules"

mkdir -p "$NODE_MODULES"
rm -rf "$NODE_MODULES/nsh-auth" "$NODE_MODULES/nsh-form" "$NODE_MODULES/nsh-query" "$NODE_MODULES/@tanstack"

for lib in form query; do
    repo="$WORK/nsh-$lib"
    git clone --quiet "https://github.com/SuperNSH/$lib.git" "$repo"
    # Sibling libraries migrate to the root layout at their own pace; support both.
    if [ -d "$repo/packages/nsh-$lib" ]; then
        (cd "$repo/packages/nsh-$lib" && bun install)
        cp -R "$repo/packages/nsh-$lib" "$NODE_MODULES/nsh-$lib"
    else
        (cd "$repo" && bun install)
        mkdir -p "$NODE_MODULES/nsh-$lib"
        (cd "$repo" && tar -cf - --exclude=.git --exclude=target --exclude=examples --exclude=.nsh .) \
            | (cd "$NODE_MODULES/nsh-$lib" && tar -xf -)
    fi
done

ls "$NODE_MODULES"
