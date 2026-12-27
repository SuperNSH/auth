#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."

PLATFORM=$1
app=$2
LOG=$(mktemp)
OUTPUT=$(mktemp)
. tools/e2e/lib.sh

node tools/mock-oauth/main.mjs --port 8755 &
mock=$!
pid=
trap 'kill $mock ${pid:-} 2> /dev/null || true' EXIT

logs() {
  find "$HOME/.local/share" "$HOME/Library/Application Support" "$HOME/AppData" \
    -type f -name app.log -path '*e2e*' 2> /dev/null | head -n 1 || true
}
read_log() {
  local file
  file=$(logs)
  { cat "$OUTPUT"; [ -z "$file" ] || tail -n "+$((seen + 1))" "$file"; } > "$LOG"
}
dump_log() { cat "$LOG"; }
seen=0
start_app() {
  local file
  file=$(logs)
  seen=0
  [ -z "$file" ] || seen=$(wc -l < "$file")
  "$app" > "$OUTPUT" 2>&1 &
  pid=$!
}
stop_app() {
  kill "$pid" 2> /dev/null || true
  wait "$pid" 2> /dev/null || true
  pid=
}
approve() {
  # why: the runner's default browser may already have followed the redirect.
  curl -sSL --max-time 30 -o /dev/null "$1" || true
}

scenario
