#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

apk=$1
package=dev.supernsh.auth.e2e
PLATFORM=android
LOG=$(mktemp)
. tools/e2e/lib.sh

node tools/mock-oauth/main.mjs --port 8755 &
mock=$!
trap 'kill $mock' EXIT

adb reverse tcp:8755 tcp:8755
# why: Chrome's first-run screens would close the custom tab before the redirect arrives.
adb shell 'echo "chrome --disable-fre --no-default-browser-check --no-first-run" > /data/local/tmp/chrome-command-line'
adb shell am set-debug-app --persistent com.android.chrome || true
adb install -r "$apk"

read_log() { adb logcat -d -s nsh > "$LOG"; }
dump_log() {
  adb logcat -d | tail -n 300
  echo "--- app log"
  adb logcat -d -s nsh chromium cr_CustomTab | tail -n 80
}
start_app() {
  adb logcat -c
  adb shell monkey -p $package -c android.intent.category.LAUNCHER 1 > /dev/null
}
stop_app() {
  adb shell am force-stop $package
  adb shell am force-stop com.android.chrome || true
}
approve() {
  local location
  location=$(curl -sS -o /dev/null -w '%{redirect_url}' "$1")
  sleep 3
  adb shell "am start -a android.intent.action.VIEW -d '$location' $package" > /dev/null
}

scenario
