#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SIM_UDID="${SIM_UDID:-DEE48BA7-1919-47BC-A04A-887B6D2AB046}"
APP="$SCRIPT_DIR/build/derived/Build/Products/Debug-iphonesimulator/NshAuthSandbox.app"
RESOLVED="$SCRIPT_DIR/NshAuthHostIOS.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved"

if [ -z "${NSH_EMBED_DIR:-}" ]; then
    NSH_EMBED_DIR=$("$SCRIPT_DIR/../../tools/fetch-nsh-embed.sh" ios)
fi
[ -f "$NSH_EMBED_DIR/NativeShellDev.xcframework/Info.plist" ] && [ -f "$NSH_EMBED_DIR/NativeShell.xcframework/Info.plist" ] \
    || { echo "gate failed: no NativeShell(Dev).xcframework in $NSH_EMBED_DIR" >&2; exit 1; }

"$SCRIPT_DIR/scripts/demo-bundle.sh" --force

"$SCRIPT_DIR/../../native/ios/tests/auth-signin-math-test.sh"

[ -f "$RESOLVED" ] || { echo "gate failed: no Package.resolved at $RESOLVED; run the bootstrap resolve documented in this script's header" >&2; exit 1; }
TARGET_INTERMEDIATES="$SCRIPT_DIR/build/derived/Build/Intermediates.noindex/NshAuthHostIOS.build/Debug-iphonesimulator/NshAuthSandbox.build"
rm -rf "$APP" "$TARGET_INTERMEDIATES"
xcodebuild \
    -project "$SCRIPT_DIR/NshAuthHostIOS.xcodeproj" \
    -scheme NshAuthSandbox \
    -configuration Debug \
    -destination "id=$SIM_UDID" \
    -derivedDataPath "$SCRIPT_DIR/build/derived" \
    -onlyUsePackageVersionsFromResolvedFile \
    -resolvePackageDependencies \
    NSH_EMBED_DIR="$NSH_EMBED_DIR"
xcodebuild \
    -project "$SCRIPT_DIR/NshAuthHostIOS.xcodeproj" \
    -scheme NshAuthSandbox \
    -configuration Debug \
    -destination "id=$SIM_UDID" \
    -derivedDataPath "$SCRIPT_DIR/build/derived" \
    -onlyUsePackageVersionsFromResolvedFile \
    NSH_EMBED_DIR="$NSH_EMBED_DIR" \
    build

[ -d "$APP" ] || { echo "gate failed: no app at $APP" >&2; exit 1; }
[ -f "$APP/nsh/bundle.nshc" ] || { echo "gate failed: nsh/bundle.nshc missing from the app bundle" >&2; exit 1; }
plutil -extract CFBundleURLTypes.0.CFBundleURLSchemes.0 raw "$APP/Info.plist" | grep -qx 'nsh.auth.sandbox' \
    || { echo "gate failed: URL scheme nsh.auth.sandbox not registered" >&2; exit 1; }
plutil -extract CFBundleURLTypes.1.CFBundleURLSchemes.0 raw "$APP/Info.plist" | grep -qx 'com.googleusercontent.apps.nsh-auth-sandbox' \
    || { echo "gate failed: reversed Google client-id scheme not registered" >&2; exit 1; }
plutil -extract CFBundleURLTypes.2.CFBundleURLSchemes.0 raw "$APP/Info.plist" | grep -qx 'fb1234567890123456' \
    || { echo "gate failed: URL scheme fb1234567890123456 not registered" >&2; exit 1; }
grep -q 'com.apple.developer.applesignin' "$APP/NshAuthSandbox" \
    || { echo "gate failed: com.apple.developer.applesignin not embedded in the app executable" >&2; exit 1; }
SECRET_LINE_PAT="client_secret[\"']?[[:space:]]*[=:][[:space:]]*['\"]?[A-Za-z0-9._~-]{8,}"
SECRET_XML_PAT='<string>[^<]*[A-Za-z0-9._~-]{8,}[^<]*</string>'
SECRET_VALUE="planted-secret-value-42"

plist_secret_hits() {
    while IFS= read -r -d '' f; do
        plutil -convert xml1 -o - "$f" 2>/dev/null || cat "$f"
    done | grep -A1 '<key>client_secret</key>' | grep -E "$SECRET_XML_PAT"
}

SELFTEST=$(mktemp -d)
trap 'rm -rf "$SELFTEST"' EXIT
printf 'x=1&client_secret=%s&grant_type=x\n' "$SECRET_VALUE" > "$SELFTEST/query.txt"
printf '"client_secret": "%s"\n' "$SECRET_VALUE" > "$SELFTEST/double-quoted.json"
printf "'client_secret': '%s'\n" "$SECRET_VALUE" > "$SELFTEST/single-quoted.txt"
printf '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict>\n<key>client_secret</key>\n<string>%s</string>\n</dict></plist>\n' "$SECRET_VALUE" > "$SELFTEST/textual.plist"
plutil -convert binary1 -o "$SELFTEST/binary.plist" "$SELFTEST/textual.plist"
printf 'client_id=x&redirect_uri=y&client_secret=\n' > "$SELFTEST/sdk-constant.txt"
grep -Eq "$SECRET_LINE_PAT" "$SELFTEST/query.txt" \
    || { echo "gate failed: secret scan self-test missed the url/query form" >&2; exit 1; }
grep -Eq "$SECRET_LINE_PAT" "$SELFTEST/double-quoted.json" \
    || { echo "gate failed: secret scan self-test missed the double-quoted form" >&2; exit 1; }
grep -Eq "$SECRET_LINE_PAT" "$SELFTEST/single-quoted.txt" \
    || { echo "gate failed: secret scan self-test missed the single-quoted form" >&2; exit 1; }
find "$SELFTEST/textual.plist" -print0 | plist_secret_hits | grep -q . \
    || { echo "gate failed: secret scan self-test missed the textual plist form" >&2; exit 1; }
find "$SELFTEST/binary.plist" -print0 | plist_secret_hits | grep -q . \
    || { echo "gate failed: secret scan self-test missed the BINARY plist form" >&2; exit 1; }
grep -Eq "$SECRET_LINE_PAT" "$SELFTEST/sdk-constant.txt" \
    && { echo "gate failed: secret scan self-test false-positives on the bare SDK constant" >&2; exit 1; }

if grep -rEq "$SECRET_LINE_PAT" "$APP" 2>/dev/null; then
    echo "gate failed: an embedded client_secret value was found in the app bundle" >&2
    exit 1
fi
find "$APP" -type f \( -name '*.plist' -o -name '*.entitlements' -o -name '*.xml' \) -print0 \
    | plist_secret_hits | grep -q . \
    && { echo "gate failed: a plist-embedded client_secret value was found in the app bundle" >&2; exit 1; }

"$SCRIPT_DIR/scripts/first-screen.sh" "$SIM_UDID" "$APP" "$SCRIPT_DIR/build/first-screen"

echo "gate passed: $APP"
