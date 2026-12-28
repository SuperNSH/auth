#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
udid=$1
app=$2
out=$3
mkdir -p "$out"
bundle=$(plutil -extract CFBundleIdentifier raw "$app/Info.plist")
xcrun swiftc "$SCRIPT_DIR/screen-text.swift" -o "$out/screen-text"
xcrun simctl boot "$udid" 2>/dev/null || true
xcrun simctl bootstatus "$udid" >/dev/null
xcrun simctl uninstall "$udid" "$bundle" 2>/dev/null || true
xcrun simctl install "$udid" "$app"
trap 'xcrun simctl uninstall "$udid" "$bundle" >/dev/null 2>&1 || true' EXIT
started=$(date '+%Y-%m-%d %H:%M:%S')
xcrun simctl launch "$udid" "$bundle"

verdict=blank
text=
tries=0
while [ "$tries" -lt 30 ]; do
    tries=$((tries + 1))
    sleep 2
    xcrun simctl io "$udid" screenshot "$out/first-screen.png" >/dev/null 2>&1
    text=$("$out/screen-text" "$out/first-screen.png")
    case "$text" in
        *"nsh error"*) verdict=error; break ;;
        *"Sign in"*) verdict=shown; break ;;
    esac
done
xcrun simctl spawn "$udid" log show --start "$started" --info --style compact \
    --predicate 'process == "NshAuthSandbox"' > "$out/app.log" || true

echo "screen ($verdict), screenshot $out/first-screen.png, log $out/app.log:"
printf '%s\n' "$text"
if [ "$verdict" != shown ]; then
    grep -iE 'nsh error|could not load' "$out/app.log" | tail -n 20 || true
    echo "first screen did not show" >&2
    exit 1
fi
