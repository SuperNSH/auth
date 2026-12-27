#!/bin/sh
set -eu
udid=$1
root=$(cd "$(dirname "$0")/../.." && pwd)
work=${CARGO_TARGET_DIR:-$root/target}/ios-test
mkdir -p "$work"
derq query -f xml -i "$root/tools/ios-test/test.xcent" -o "$work/test.der" --raw
export RUSTFLAGS="-C link-arg=-Wl,-sectcreate,__TEXT,__entitlements,$root/tools/ios-test/test.xcent -C link-arg=-Wl,-sectcreate,__TEXT,__ents_der,$work/test.der"
cargo test -p nsh-auth --target aarch64-apple-ios-sim --test ios_keychain --no-run --message-format=json > "$work/build.json"
binary=$(python3 -I -c 'import json,sys
for line in open(sys.argv[1]):
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m.get("executable") and m["target"]["name"] == "ios_keychain":
        print(m["executable"])' "$work/build.json")
[ -n "$binary" ]
xcrun simctl spawn "$udid" "$binary" --test-threads=1
