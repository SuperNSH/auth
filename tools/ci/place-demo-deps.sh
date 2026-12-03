#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="${RUNNER_TEMP:-$(mktemp -d)}"
NODE_MODULES="$ROOT/examples/demo/node_modules"

mkdir -p "$NODE_MODULES"
rm -rf "$NODE_MODULES/nsh-auth" "$NODE_MODULES/nsh-form" "$NODE_MODULES/nsh-query" "$NODE_MODULES/@tanstack"

cp -R "$ROOT/packages/nsh-auth" "$NODE_MODULES/nsh-auth"

for lib in form query; do
    git clone --quiet "https://github.com/SuperNSH/$lib.git" "$WORK/nsh-$lib"
    (cd "$WORK/nsh-$lib/packages/nsh-$lib" && bun install)
    cp -R "$WORK/nsh-$lib/packages/nsh-$lib" "$NODE_MODULES/nsh-$lib"
done

ls "$NODE_MODULES"
