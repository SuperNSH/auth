MARK=NSH_AUTH_E2E
WAIT_SECONDS=${WAIT_SECONDS:-180}

wait_for() {
  local want=$1 i
  for ((i = 0; i < WAIT_SECONDS; i++)); do
    read_log
    if grep -qF "$MARK failed" "$LOG"; then break; fi
    if grep -qF "$MARK $want" "$LOG"; then
      echo "ok: $want"
      return 0
    fi
    sleep 1
  done
  echo "missing: $want" >&2
  dump_log >&2
  return 1
}

authorize_url() {
  grep -F "$MARK authorize " "$LOG" | head -n 1 | sed "s/.*$MARK authorize //" | tr -d '\r'
}

scenario() {
  start_app
  wait_for "platform $PLATFORM"
  wait_for "store ok"
  wait_for "restored idle"
  wait_for "authorize http"
  approve "$(authorize_url)"
  wait_for "signed-in authenticated nsh-sandbox-mock-user-0001"
  stop_app

  start_app
  wait_for "restored authenticated nsh-sandbox-mock-user-0001"
  wait_for "refreshed authenticated"
  wait_for "signed-out idle"
  stop_app

  start_app
  wait_for "restored idle"
  wait_for "authorize http"
  stop_app
  echo "$PLATFORM: signed in, kept the session over a restart, refreshed, signed out"
}
