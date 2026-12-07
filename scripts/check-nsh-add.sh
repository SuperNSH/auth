#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

version=$(cargo metadata --no-deps --format-version 1 | jq -er '.packages[] | select(.name == "nsh-auth") | .version')
package=$PWD/target/package/nsh-auth-$version
if [ ! -d "$package" ]; then
  [ -f "$package.crate" ] || { echo "missing $package.crate; run scripts/publish-crates.sh verify first" >&2; exit 1; }
  tar xzf "$package.crate" -C target/package
fi

app=$(mktemp -d)
trap 'rm -rf "$app"' EXIT
cd "$app"
echo '{ "name": "consumer", "id": "dev.supernsh.consumer", "entry": "App.tsx" }' > nsh.json
cat > App.tsx <<'TSX'
import { mount, Text } from "nsh";
import { createAuth, MemoryStore } from "nsh-auth";
import { base64urlEncode } from "nsh-auth/testing";

const auth = createAuth({ clientId: "consumer-client", redirectUri: "com.example.consumer://callback" });
const store = new MemoryStore();
const label = `${typeof auth.signIn}:${typeof store.load}:${typeof base64urlEncode}`;

mount(() => <Text>{label}</Text>);
TSX
nsh init .
nsh add --path "$package"
nsh check
nsh build
sed -i.bak 's/createAuth/createAuthd/g' App.tsx
if nsh check > check.log 2>&1; then echo "nsh check accepted a misspelled import" >&2; exit 1; fi
grep -q "createAuthd" check.log
