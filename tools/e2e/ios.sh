#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

udid=$1
app=$2
package=dev.supernsh.auth.e2e
PLATFORM=ios
LOG=$(mktemp)
. tools/e2e/lib.sh

xcrun simctl install "$udid" "$app"
xcrun simctl spawn "$udid" log stream --level info --style compact --predicate 'eventMessage CONTAINS "NSH_AUTH_E2E"' > "$LOG" &
stream=$!
trap 'kill $stream' EXIT
sleep 5

read_log() { :; }
dump_log() {
  cat "$LOG"
  xcrun simctl spawn "$udid" log show --last 5m --info --style compact --predicate 'process CONTAINS "auth"' | tail -n 200
}

xcrun simctl launch "$udid" $package
wait_for "platform ios"
wait_for "store ok"
wait_for "restored idle"
# why: ASWebAuthenticationSession asks for a tap before it opens, so the flow stops at the sheet here.
wait_for "authorize http"
sleep 5
if grep -qF "$MARK failed" "$LOG"; then
  dump_log >&2
  exit 1
fi
echo "ios: the packaged app stores in the Keychain and presents the sign-in sheet"
