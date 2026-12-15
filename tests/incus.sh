#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_NAME="$(basename "$0")"
PROJECT_ROOT="$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)"
project_value() {
  sed -n "s/^$1:[[:space:]]*//p" "$PROJECT_ROOT/IDEA.md" | head -n 1 | tr -d '[:space:]'
}
PROJECT_NAME="$(project_value project_name)"
PROJECT_ORG="$(project_value project_org)"
INTERNAL_NAME="$(project_value internal_name)"
INTERNAL_ORG="$(project_value internal_org)"
[[ -n "$PROJECT_NAME" && -n "$PROJECT_ORG" && -n "$INTERNAL_NAME" && -n "$INTERNAL_ORG" ]] || {
  printf '%s: project identity is missing from IDEA.md\n' "$SCRIPT_NAME" >&2
  exit 1
}

MODE="${1:-all}"
case "$MODE" in
  systemd | openrc) MODES="$MODE" ;;
  all) MODES='systemd openrc' ;;
  *)
    printf 'Usage: %s [systemd|openrc|all]\n' "$SCRIPT_NAME" >&2
    exit 2
    ;;
esac

command -v incus >/dev/null 2>&1 || {
  printf '%s: Incus is required; use tests/docker.sh for the basic tier\n' "$SCRIPT_NAME" >&2
  exit 69
}
command -v docker >/dev/null 2>&1 || {
  printf '%s: Docker is required to build the binaries\n' "$SCRIPT_NAME" >&2
  exit 69
}
command -v timeout >/dev/null 2>&1 || {
  printf '%s: timeout is required\n' "$SCRIPT_NAME" >&2
  exit 69
}

INCUS_IMAGE_SYSTEMD="${INCUS_IMAGE_SYSTEMD:-images:debian/trixie}"
INCUS_IMAGE_OPENRC="${INCUS_IMAGE_OPENRC:-images:alpine/3.24}"
INCUS_CPUS="${INCUS_CPUS:-2}"
INCUS_MEM="${INCUS_MEM:-4GiB}"
INCUS_CPU_PRIORITY="${INCUS_CPU_PRIORITY:-2}"
INCUS_OP_TIMEOUT="${INCUS_OP_TIMEOUT:-60}"
INCUS_INSTALL_TIMEOUT="${INCUS_INSTALL_TIMEOUT:-900}"
INCUS_RUN_TIMEOUT="${INCUS_RUN_TIMEOUT:-3600}"
BIN_ROOT="${BINDIR:-binaries}"
if [[ "$BIN_ROOT" != /* ]]; then BIN_ROOT="$PROJECT_ROOT/$BIN_ROOT"; fi
BIN_DIR="$BIN_ROOT"
TEMP_ROOT="${TMPDIR:-/tmp}/$PROJECT_ORG"
TEST_DIR=""
CONTAINERS=()

cleanup() {
  local status=$? container
  trap - EXIT INT TERM
  for container in "${CONTAINERS[@]}"; do
    timeout "$INCUS_OP_TIMEOUT" incus delete "$container" --force >/dev/null 2>&1 || true
  done
  if [[ -n "$TEST_DIR" && -d "$TEST_DIR" ]]; then
    python3 -c 'import shutil,sys; shutil.rmtree(sys.argv[1])' "$TEST_DIR"
  fi
  exit "$status"
}
trap cleanup EXIT INT TERM

mkdir -p "$TEMP_ROOT"
TEST_DIR="$(mktemp -d "$TEMP_ROOT/$INTERNAL_NAME-XXXXXX")"
chmod 700 "$TEST_DIR"
BIN_DIR="$TEST_DIR/bin"
mkdir -p "$BIN_DIR" "$TEST_DIR/releases" "$TEST_DIR/go-mod" "$TEST_DIR/go-build"
chmod 700 "$TEST_DIR/go-mod" "$TEST_DIR/go-build"
SUFFIX="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
CONTAINER_PREFIX="${PROJECT_NAME}-${SUFFIX}"

printf '%s: building server and CLI with the project Makefile\n' "$SCRIPT_NAME"
make -C "$PROJECT_ROOT" build BINDIR="$BIN_DIR" RELDIR="$TEST_DIR/releases" GO_CACHE="$TEST_DIR/go-mod" GO_BUILD="$TEST_DIR/go-build"
[[ -x "$BIN_DIR/$PROJECT_NAME" ]] || {
  printf '%s: server binary was not built\n' "$SCRIPT_NAME" >&2
  exit 1
}

REMOTE_LIB=$(
  cat <<'REMOTE_LIB_EOF'
set -Eeuo pipefail
FAILURES=0
fail() { printf 'FAILED: %s\n' "$*" >&2; FAILURES=$((FAILURES + 1)); }
pass() { printf 'PASS: %s\n' "$*"; }
check() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$label"; else fail "$label"; fi; }
check_not() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$label"; else pass "$label"; fi; }
wait_for() { local tries="$1"; shift; local n; for ((n=0; n<tries; n++)); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
mkdir -p "${TMPDIR:-/tmp}/${PROJECT_ORG}"
TEST_TMP="$(mktemp -d "${TMPDIR:-/tmp}/${PROJECT_ORG}/${INTERNAL_NAME}-XXXXXX")"
chmod 700 "$TEST_TMP"
DEBUG_PID=""
stop_debug_server() {
  if [[ -n "$DEBUG_PID" ]] && kill -0 "$DEBUG_PID" 2>/dev/null; then
    kill "$DEBUG_PID" 2>/dev/null || true
    wait "$DEBUG_PID" 2>/dev/null || true
  fi
}
trap 'stop_debug_server; rm -r -- "$TEST_TMP"' EXIT INT TERM
CONFIG_FILE="/etc/${INTERNAL_ORG}/${INTERNAL_NAME}/server.yml"
DATA_ROOT="/var/lib/${INTERNAL_ORG}/${INTERNAL_NAME}"
CONF_ROOT="/etc/${INTERNAL_ORG}/${INTERNAL_NAME}"
port() { awk '/^server:/ {s=1; next} /^[^[:space:]#]/ {s=0} s && /^[[:space:]]+port:/ {v=$2; gsub(/[^0-9,]/, "", v); sub(/,.*/, "", v); print v; exit}' "$CONFIG_FILE"; }
api() { printf 'http://127.0.0.1:%s/api/v1/server/healthz' "$(port)"; }
healthz() { curl -q -LSsf --max-time 10 -H 'Accept: application/json' "$(api)"; }
healthz_up() { healthz | jq -e '.status' >/dev/null; }
overlay() { healthz | jq -r ".features.$1.$2"; }
if [[ "$INIT_MODE" == systemd ]]; then
  UNIT_FILE="/etc/systemd/system/${INTERNAL_NAME}.service"
  svc_active() { systemctl is-active --quiet "$INTERNAL_NAME"; }
  svc_enabled() { systemctl is-enabled --quiet "$INTERNAL_NAME"; }
  svc_pid() { systemctl show -p MainPID --value "$INTERNAL_NAME"; }
else
  UNIT_FILE="/etc/init.d/${INTERNAL_NAME}"
  svc_active() { rc-service "$INTERNAL_NAME" status 2>&1 | grep -q started; }
  svc_enabled() { rc-update show default | grep -qw "$INTERNAL_NAME"; }
  svc_pid() { cat "/var/run/${INTERNAL_ORG}/${INTERNAL_NAME}/${INTERNAL_NAME}.pid"; }
fi
svc_stopped() { ! svc_active; }
REMOTE_LIB_EOF
)

REMOTE_MAIN=$(
  cat <<'REMOTE_MAIN_EOF'
echo "=== $INIT_MODE init identity ==="
if [[ "$INIT_MODE" == systemd ]]; then
  check 'PID 1 is systemd' test "$(cat /proc/1/comm)" = systemd
else
  check 'OpenRC is running' test -d /run/openrc
  check 'systemd is not running' test ! -d /run/systemd/system
fi

"$PROJECT_NAME" --version
"$PROJECT_NAME" --help
check 'server binary exists' test -x "/usr/local/bin/$PROJECT_NAME"
SETUP_TOKEN="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
printf '%s' "$SETUP_TOKEN" | sha256sum | awk '{print $1}' >"$CONF_ROOT/setup_token.txt"
chown "$INTERNAL_NAME:$INTERNAL_NAME" "$CONF_ROOT/setup_token.txt"
chmod 600 "$CONF_ROOT/setup_token.txt"
"$PROJECT_NAME" --service --install
check 'service file installed' test -f "$UNIT_FILE"
if [[ "$INIT_MODE" == openrc ]]; then
  check 'OpenRC script uses openrc-run' grep -q '^#!/sbin/openrc-run' "$UNIT_FILE"
  check 'OpenRC script is executable' test -x "$UNIT_FILE"
  check_not 'OpenRC script is not SysV' grep -q 'BEGIN INIT INFO' "$UNIT_FILE"
fi
check 'service enabled at boot' svc_enabled
check 'service active after install' wait_for 30 svc_active
check 'health answers after install' wait_for 60 healthz_up
check 'service account exists' getent passwd "$INTERNAL_NAME"
check 'server process runs as service account' test "$(stat -c %U "/proc/$(svc_pid)")" = "$INTERNAL_NAME"

OLD_PID="$(svc_pid)"
"$PROJECT_NAME" --service restart
check 'service active after restart' wait_for 30 svc_active
check 'health answers after restart' wait_for 60 healthz_up
check 'restart replaced the process' test "$(svc_pid)" != "$OLD_PID"
"$PROJECT_NAME" --service stop
check 'service stopped' wait_for 30 svc_stopped
check_not 'health is down while stopped' curl -q -LSsf --max-time 3 "$(api)"
"$PROJECT_NAME" --service start
check 'service active after start' wait_for 30 svc_active
check 'health answers after start' wait_for 60 healthz_up

printf '%s\n' '=== API and frontend smoke checks ==='
curl -q -LSsf -H 'Accept: application/json' "$(api)" | jq -e '.status' >/dev/null || fail 'health JSON'
curl -q -LSsf -H 'Accept: text/plain' "$(api)" | grep -q '^status: ' || fail 'health text'
curl -q -LSsf -H 'Accept: text/html' "http://127.0.0.1:$(port)/server/healthz" | grep -qi '<!doctype html>' || fail 'health HTML'
curl -q -LSsf "http://127.0.0.1:$(port)/groups" | grep -qi '<!doctype html>' || fail 'group list page'
curl -q -LSsf "http://127.0.0.1:$(port)/server/help" | grep -qi '<!doctype html>' || fail 'server help page'
SLASH_STATUS="$(curl -q -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$(port)/api/v1/")"
[[ "$SLASH_STATUS" == 301 ]] || fail "API trailing slash returned $SLASH_STATUS"

printf '%s\n' '=== Setup, login, admin and CLI ==='
if [[ -z "$SETUP_TOKEN" ]]; then fail 'setup token is available'; else
  SETUP_PASSWORD="Test-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
  COOKIE_JAR="$TEST_TMP/setup-cookies"
  curl -q -LSsf -c "$COOKIE_JAR" "http://127.0.0.1:$(port)/server/administration/setup" > "$TEST_TMP/setup.html"
  CSRF="$(sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' "$TEST_TMP/setup.html" | head -n 1)"
  if [[ -z "$CSRF" ]]; then fail 'setup page has CSRF token'; else
    SETUP_STATUS="$(curl -q -s -o /dev/null -w '%{http_code}' -b "$COOKIE_JAR" -c "$COOKIE_JAR" --data-urlencode "csrf_token=$CSRF" --data-urlencode "setup_token=$SETUP_TOKEN" "http://127.0.0.1:$(port)/server/administration/setup")"
    [[ "$SETUP_STATUS" == 200 ]] || fail "setup token validation returned $SETUP_STATUS"
    SETUP_API="http://127.0.0.1:$(port)/api/v1/server/administration/setup"
    curl -q --fail --silent --show-error -H "Authorization: Bearer $SETUP_TOKEN" -H 'Content-Type: application/json' -d "{\"username\":\"steward\",\"email\":\"admin@example.test\",\"password\":\"$SETUP_PASSWORD\",\"password_confirm\":\"$SETUP_PASSWORD\"}" "$SETUP_API/account" >/dev/null || fail 'administrator account setup'
    curl -q --fail --silent --show-error -H "Authorization: Bearer $SETUP_TOKEN" -H 'Content-Type: application/json' -d '{}' "$SETUP_API/token" >/dev/null || fail 'administrator API token setup'
    curl -q --fail --silent --show-error -H "Authorization: Bearer $SETUP_TOKEN" -H 'Content-Type: application/json' -d '{"app_name":"usenexus","fqdn":"localhost","mode":"production","timezone":"UTC"}' "$SETUP_API/config" >/dev/null || fail 'server configuration setup'
    curl -q --fail --silent --show-error -H "Authorization: Bearer $SETUP_TOKEN" -H 'Content-Type: application/json' -d '{"enable_totp":false}' "$SETUP_API/security" >/dev/null || fail 'server security setup'
    curl -q --fail --silent --show-error -H "Authorization: Bearer $SETUP_TOKEN" -H 'Content-Type: application/json' -d '{"ssl_enabled":false,"users_enabled":false}' "$SETUP_API/services" >/dev/null || fail 'optional services setup'
    curl -q --fail --silent --show-error -X POST -H "Authorization: Bearer $SETUP_TOKEN" "$SETUP_API/complete" >/dev/null || fail 'setup completion'
    unset SETUP_TOKEN
  fi
  LOGIN_JAR="$TEST_TMP/login-cookies"
  curl -q -LSsf -c "$LOGIN_JAR" "http://127.0.0.1:$(port)/server/auth/login?admin=1" > "$TEST_TMP/login.html"
  LOGIN_CSRF="$(sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' "$TEST_TMP/login.html" | head -n 1)"
  LOGIN_STATUS="$(curl -q -s -o /dev/null -w '%{http_code}' -b "$LOGIN_JAR" -c "$LOGIN_JAR" --data-urlencode "csrf_token=$LOGIN_CSRF" --data-urlencode 'username=steward' --data-urlencode "password=$SETUP_PASSWORD" "http://127.0.0.1:$(port)/server/auth/login?admin=1")"
  [[ "$LOGIN_STATUS" == 303 ]] || fail "admin login returned $LOGIN_STATUS"
  unset SETUP_PASSWORD
  curl -q -LSsf -b "$LOGIN_JAR" "http://127.0.0.1:$(port)/server/administration" | grep -q 'Server administration' || fail 'admin dashboard renders'
fi
if [[ -x "/usr/local/bin/${PROJECT_NAME}-cli" ]]; then
  "${PROJECT_NAME}-cli" --version
  "${PROJECT_NAME}-cli" --help
  cp "/usr/local/bin/${PROJECT_NAME}-cli" "$TEST_TMP/renamed-cli"
  chmod +x "$TEST_TMP/renamed-cli"
  "$TEST_TMP/renamed-cli" --help 2>&1 | grep -q renamed-cli || fail 'CLI rename is reflected in help'
fi
cp "/usr/local/bin/$PROJECT_NAME" "$TEST_TMP/renamed-server"
chmod +x "$TEST_TMP/renamed-server"
"$TEST_TMP/renamed-server" --help 2>&1 | grep -q renamed-server || fail 'server rename is reflected in help'

printf '%s\n' '=== Operator-token route authentication ==='
mkdir -p "$TEST_TMP/debug-config" "$TEST_TMP/debug-data" "$TEST_TMP/debug-cache" "$TEST_TMP/debug-log" "$TEST_TMP/debug-backup"
"$PROJECT_NAME" --config "$TEST_TMP/debug-config" --data "$TEST_TMP/debug-data" \
  --cache "$TEST_TMP/debug-cache" --log "$TEST_TMP/debug-log" --backup "$TEST_TMP/debug-backup" \
  --address 127.0.0.1 --port 64581 --nntp-port 0 --nntps-port 0 --smtp-port 0 --debug \
  >"$TEST_TMP/debug-server.log" 2>&1 &
DEBUG_PID=$!
DEBUG_URL='http://127.0.0.1:64581/debug/config'
for _ in {1..30}; do
  DEBUG_STATUS="$(curl -q -s -o /dev/null -w '%{http_code}' --max-time 3 "$DEBUG_URL" || true)"
  [[ "$DEBUG_STATUS" == 401 ]] && break
  sleep 1
done
[[ "$DEBUG_STATUS" == 401 ]] || fail "debug route without Authorization returned HTTP $DEBUG_STATUS"
OPERATOR_TOKEN="$(awk '
  /^server:/ { in_server=1; next }
  /^[^[:space:]#]/ { in_server=0 }
  in_server && /^[[:space:]]+token:[[:space:]]*/ {
    sub(/^[[:space:]]+token:[[:space:]]*/, "")
    gsub(/^\047|\047$|^\"|\"$/, "")
    print
    exit
  }
' "$TEST_TMP/debug-config/secrets.yml")"
[[ -n "$OPERATOR_TOKEN" ]] || fail 'operator token was not found in secrets.yml'
check_debug_status() {
  local route="$1" expected="$2"
  shift 2
  local status
  status="$(curl -q -s -o /dev/null -w '%{http_code}' "$@")"
  [[ "$status" == "$expected" ]] || fail "$route returned HTTP $status, expected $expected"
  pass "$route returned HTTP $status"
}
DEBUG_ROUTES=(
  '/debug|200' '/debug/vars|200' '/debug/config|200' '/debug/routes|200' '/debug/cache|200'
  '/debug/db|200' '/debug/scheduler|200' '/debug/memory|200' '/debug/goroutines|200'
  '/debug/error500|500' '/debug/pprof|200' '/debug/pprof/heap|200' '/debug/pprof/goroutine|200'
  '/debug/pprof/allocs|200' '/debug/pprof/block|200' '/debug/pprof/mutex|200'
  '/debug/pprof/threadcreate|200' '/debug/pprof/cmdline|200' '/debug/pprof/profile?seconds=1|200'
  '/debug/pprof/symbol|200|POST' '/debug/pprof/trace?seconds=1|200|GET'
)
for debug_route_entry in "${DEBUG_ROUTES[@]}"; do
  IFS='|' read -r debug_route debug_expected_status debug_method <<<"$debug_route_entry"
  debug_method="${debug_method:-GET}"
  debug_method_args=()
  [[ "$debug_method" == POST ]] && debug_method_args=(-X POST --data '')
  debug_route_url="http://127.0.0.1:64581$debug_route"
  debug_query_separator='?'
  [[ "$debug_route_url" == *\?* ]] && debug_query_separator='&'
  check_debug_status "$debug_route" 401 "${debug_method_args[@]}" "$debug_route_url"
  check_debug_status "$debug_route" 401 "${debug_method_args[@]}" -H 'Authorization: Bearer wrong_token' "$debug_route_url"
  check_debug_status "$debug_route" 403 "${debug_method_args[@]}" -H 'Authorization: Bearer own_test_owner_token' "$debug_route_url"
  check_debug_status "$debug_route" "$debug_expected_status" "${debug_method_args[@]}" -H "Authorization: Bearer $OPERATOR_TOKEN" "$debug_route_url"
  check_debug_status "$debug_route" 401 "${debug_method_args[@]}" "$debug_route_url${debug_query_separator}token=$OPERATOR_TOKEN"
done
unset OPERATOR_TOKEN
stop_debug_server
DEBUG_PID=""

printf '%s\n' '=== Tor hidden service ==='
check 'Tor binary is installed' command -v tor
check 'Tor feature is enabled' test "$(overlay tor enabled)" = true
case "$(overlay tor status)" in disabled|starting|healthy|unavailable) pass 'Tor status uses contract value' ;; *) fail 'Tor status is invalid' ;; esac
for _ in $(seq 1 "${TOR_WAIT:-300}"); do [[ "$(overlay tor status)" == healthy ]] && break; sleep 1; done
if [[ "$(overlay tor status)" == healthy ]]; then
  [[ "$(overlay tor hostname)" =~ ^[a-z2-7]{56}\.onion$ ]] || fail 'Tor hostname is v3 onion address'
  check 'Tor is running' test "$(overlay tor running)" = true
  check 'Tor health check is ok' test "$(healthz | jq -r '.checks.tor')" = ok
  check 'Tor hostname is persisted' test -s "$DATA_ROOT/tor/site/hostname"
  for d in "$CONF_ROOT/tor" "$DATA_ROOT/tor" "$DATA_ROOT/tor/site"; do check "$d has mode 700" test "$(stat -c %a "$d")" = 700; done
elif [[ "${REQUIRE_OVERLAY:-0}" == 1 ]]; then
  fail "Tor did not bootstrap within ${TOR_WAIT:-300}s"
else
  printf 'SKIP: Tor did not bootstrap within %ss; checking contract status\n' "${TOR_WAIT:-300}" >&2
  case "$(overlay tor status)" in starting) check 'starting Tor check is ok' test "$(healthz | jq -r '.checks.tor')" = ok ;; unavailable) check 'unavailable Tor check is degraded' test "$(healthz | jq -r '.checks.tor')" = degraded ;; *) fail 'Tor status is valid without bootstrap' ;; esac
fi
healthz | grep -Eq '/(etc|var|home|config|data)/' && fail 'health response does not expose filesystem paths' || pass 'health response does not expose filesystem paths'
TOR_BIN="$(command -v tor)"
mv "$TOR_BIN" "${TOR_BIN}.hidden"
"$PROJECT_NAME" --service restart
wait_for 60 healthz_up || fail 'health answers after disabling Tor'
check 'Tor is disabled without binary' test "$(overlay tor enabled)" = false
check 'Tor hostname is empty without binary' test -z "$(overlay tor hostname)"
check 'Tor check is omitted without binary' test "$(healthz | jq '(.checks | has("tor"))')" = false
mv "${TOR_BIN}.hidden" "$TOR_BIN"
"$PROJECT_NAME" --service restart
wait_for 60 healthz_up || fail 'health answers after restoring Tor'

printf '%s\n' '=== I2P system-container default and opt-in ==='
check 'i2pd binary is installed' command -v i2pd
check 'server config is private' test "$(stat -c %a "$CONF_ROOT/server.yml")" = 600
check 'I2P is disabled by default' test "$(overlay i2p enabled)" = false
check 'I2P status is disabled by default' test "$(overlay i2p status)" = disabled
check 'I2P check is omitted by default' test "$(healthz | jq '(.checks | has("i2p"))')" = false
mkdir -p "$CONF_ROOT/server.d"
printf 'server:\n  i2p:\n    enabled: true\n' > "$CONF_ROOT/server.d/50-i2p.yml"
chown "$INTERNAL_NAME:$INTERNAL_NAME" "$CONF_ROOT/server.d" "$CONF_ROOT/server.d/50-i2p.yml"
chmod 700 "$CONF_ROOT/server.d"
chmod 600 "$CONF_ROOT/server.d/50-i2p.yml"
"$PROJECT_NAME" --service restart
wait_for 60 healthz_up || fail 'health answers after enabling I2P'
check 'I2P enabled by drop-in' test "$(overlay i2p enabled)" = true
check 'I2P provider is i2pd' test "$(overlay i2p provider)" = i2pd
case "$(overlay i2p status)" in starting|healthy|unavailable) pass 'I2P status uses contract value' ;; *) fail 'I2P status is invalid while enabled' ;; esac
for _ in $(seq 1 "${I2P_WAIT:-600}"); do [[ "$(overlay i2p status)" == healthy ]] && break; sleep 1; done
if [[ "$(overlay i2p status)" == healthy ]]; then
  [[ "$(overlay i2p hostname)" =~ ^[a-z2-7]{52}\.b32\.i2p$ ]] || fail 'I2P hostname is a b32 address'
  check 'I2P is running' test "$(overlay i2p running)" = true
  check 'I2P health check is ok' test "$(healthz | jq -r '.checks.i2p')" = ok
  check 'I2P destination is persisted' find "$DATA_ROOT/i2p/site" -type f -size +0
elif [[ "${REQUIRE_OVERLAY:-0}" == 1 ]]; then
  fail "I2P did not bootstrap within ${I2P_WAIT:-600}s"
else
  printf 'SKIP: I2P did not bootstrap within %ss; checking contract status\n' "${I2P_WAIT:-600}" >&2
fi
healthz | grep -Eq '/(etc|var|home|config|data)/' && fail 'health response does not expose filesystem paths' || pass 'health response does not expose filesystem paths'
I2PD_BIN="$(command -v i2pd)"
mv "$I2PD_BIN" "${I2PD_BIN}.hidden"
"$PROJECT_NAME" --service restart
wait_for 60 healthz_up || fail 'health answers after disabling I2P provider'
check 'I2P disabled without provider' test "$(overlay i2p enabled)" = false
check 'I2P reports no provider' test "$(overlay i2p provider)" = none
check 'I2P check is omitted without provider' test "$(healthz | jq '(.checks | has("i2p"))')" = false
mv "${I2PD_BIN}.hidden" "$I2PD_BIN"
rm -f "$CONF_ROOT/server.d/50-i2p.yml"
"$PROJECT_NAME" --service restart
wait_for 60 healthz_up || fail 'health answers after restoring I2P provider'

[[ "$FAILURES" -eq 0 ]] || { printf '%s checks failed\n' "$FAILURES" >&2; exit 1; }
REMOTE_MAIN_EOF
)

REMOTE_AFTER=$(
  cat <<'REMOTE_AFTER_EOF'
echo "=== $INIT_MODE boot persistence ==="
check 'service still enabled after reboot' svc_enabled
check 'service active after reboot' wait_for 120 svc_active
check 'health answers after reboot' wait_for 120 healthz_up
"$PROJECT_NAME" --service --disable
check_not 'service not enabled after disable' svc_enabled
check 'service stopped after disable' wait_for 30 svc_stopped
check 'service file kept after disable' test -f "$UNIT_FILE"
"$PROJECT_NAME" --service --install
check 'service enabled after reinstall' svc_enabled
check 'service active after reinstall' wait_for 30 svc_active
check 'health answers after reinstall' wait_for 60 healthz_up
printf 'y\n' | "$PROJECT_NAME" --service --uninstall
check_not 'service file removed after uninstall' test -e "$UNIT_FILE"
check_not 'service not enabled after uninstall' svc_enabled
check 'service not active after uninstall' wait_for 30 svc_stopped
check_not 'data directory removed after uninstall' test -d "$DATA_ROOT"
[[ "$FAILURES" -eq 0 ]] || { printf '%s checks failed\n' "$FAILURES" >&2; exit 1; }
REMOTE_AFTER_EOF
)

iexec() {
  local seconds="$1" container="$2"
  shift 2
  timeout "$seconds" incus exec "$container" -- "$@"
}
remote() {
  local container="$1" init="$2"
  shift 2
  printf '%s\n' "$@" | timeout "$INCUS_RUN_TIMEOUT" incus exec "$container" -- env \
    INIT_MODE="$init" PROJECT_NAME="$PROJECT_NAME" PROJECT_ORG="$PROJECT_ORG" \
    INTERNAL_NAME="$INTERNAL_NAME" INTERNAL_ORG="$INTERNAL_ORG" \
    REQUIRE_OVERLAY="${REQUIRE_OVERLAY:-0}" TOR_WAIT="${TOR_WAIT:-300}" I2P_WAIT="${I2P_WAIT:-600}" bash -s
}
wait_boot() {
  local container="$1" init="$2" i state
  for ((i = 0; i < 60; i++)); do
    iexec "$INCUS_OP_TIMEOUT" "$container" true 2>/dev/null && break
    sleep 1
  done
  if [[ "$init" == systemd ]]; then
    for ((i = 0; i < 90; i++)); do
      state="$(iexec "$INCUS_OP_TIMEOUT" "$container" systemctl is-system-running 2>/dev/null || true)"
      [[ -n "$state" && "$state" != starting ]] && break
      sleep 1
    done
  else
    for ((i = 0; i < 60; i++)); do
      iexec "$INCUS_OP_TIMEOUT" "$container" test -d /run/openrc 2>/dev/null && break
      sleep 1
    done
  fi
  for ((i = 0; i < 60; i++)); do
    iexec "$INCUS_OP_TIMEOUT" "$container" sh -c 'ip route | grep "^default" >/dev/null' 2>/dev/null && break
    sleep 1
  done
}
run_mode() {
  local init="$1" image container
  if [[ "$init" == systemd ]]; then image="$INCUS_IMAGE_SYSTEMD"; else image="$INCUS_IMAGE_OPENRC"; fi
  container="${CONTAINER_PREFIX}-${init}"
  CONTAINERS+=("$container")
  printf '%s: launching %s container %s\n' "$SCRIPT_NAME" "$init" "$container"
  timeout "$INCUS_INSTALL_TIMEOUT" incus launch "$image" "$container" \
    -c limits.cpu="$INCUS_CPUS" -c limits.memory="$INCUS_MEM" -c limits.cpu.priority="$INCUS_CPU_PRIORITY"
  wait_boot "$container" "$init"
  if [[ "$init" == systemd ]]; then
    iexec "$INCUS_INSTALL_TIMEOUT" "$container" bash -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq bash curl jq file tor i2pd tzdata ca-certificates' >/dev/null
    iexec "$INCUS_OP_TIMEOUT" "$container" systemctl disable --now tor.service tor@default.service i2pd.service 2>/dev/null || true
  else
    iexec "$INCUS_INSTALL_TIMEOUT" "$container" sh -c 'apk add --no-cache bash curl jq file tor i2pd tzdata ca-certificates' >/dev/null
    iexec "$INCUS_OP_TIMEOUT" "$container" sh -c 'rc-service tor stop; rc-service i2pd stop; rc-update del tor; rc-update del i2pd' 2>/dev/null || true
  fi
  incus file push "$BIN_DIR/$PROJECT_NAME" "$container/usr/local/bin/"
  iexec "$INCUS_OP_TIMEOUT" "$container" chmod +x "/usr/local/bin/$PROJECT_NAME"
  if [[ -x "$BIN_DIR/${PROJECT_NAME}-cli" ]]; then
    incus file push "$BIN_DIR/${PROJECT_NAME}-cli" "$container/usr/local/bin/"
    iexec "$INCUS_OP_TIMEOUT" "$container" chmod +x "/usr/local/bin/${PROJECT_NAME}-cli"
  fi
  remote "$container" "$init" "$REMOTE_LIB" "$REMOTE_MAIN"
  printf '%s: rebooting %s container %s\n' "$SCRIPT_NAME" "$init" "$container"
  timeout "$INCUS_OP_TIMEOUT" incus restart "$container"
  wait_boot "$container" "$init"
  remote "$container" "$init" "$REMOTE_LIB" "$REMOTE_AFTER"
}
for init in $MODES; do run_mode "$init"; done
printf '%s: Incus checks passed (%s)\n' "$SCRIPT_NAME" "$MODES"
