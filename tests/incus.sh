#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_NAME="$(basename "$0")"
PROJECT_ROOT="$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)"
__project_value() {
  sed -n "s/^$1:[[:space:]]*//p" "$PROJECT_ROOT/IDEA.md" | head -n 1 | tr -d '[:space:]'
}
PROJECT_NAME="$(__project_value project_name)"
PROJECT_ORG="$(__project_value project_org)"
INTERNAL_NAME="$(__project_value internal_name)"
INTERNAL_ORG="$(__project_value internal_org)"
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

__cleanup() {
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
trap __cleanup EXIT INT TERM

mkdir -p "$TEMP_ROOT"
TEST_DIR="$(mktemp -d "$TEMP_ROOT/$INTERNAL_NAME-XXXXXX")"
chmod 700 "$TEST_DIR"
CACHE_ROOT="${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME/go"
GO_CACHE="${GO_CACHE:-$CACHE_ROOT/mod}"
GO_BUILD="${GO_BUILD:-$CACHE_ROOT/build}"
BIN_DIR="$TEST_DIR/go/bin"
mkdir -p "$BIN_DIR" "$GO_CACHE" "$GO_BUILD"
chmod 700 "$GO_CACHE" "$GO_BUILD"
SUFFIX="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
CONTAINER_PREFIX="${PROJECT_NAME}-${SUFFIX}"

bash "$PROJECT_ROOT/tests/build-test-binaries.sh" "$BIN_DIR" "$TEST_DIR" "$GO_CACHE" "$GO_BUILD"
[[ -x "$BIN_DIR/$PROJECT_NAME" ]] || {
  printf '%s: server binary was not built\n' "$SCRIPT_NAME" >&2
  exit 1
}

REMOTE_LIB=$(
  cat <<'REMOTE_LIB_EOF'
set -Eeuo pipefail
FAILURES=0
__fail() { printf 'FAILED: %s\n' "$*" >&2; FAILURES=$((FAILURES + 1)); }
__pass() { printf 'PASS: %s\n' "$*"; }
__check() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then __pass "$label"; else __fail "$label"; fi; }
__check_not() { local label="$1"; shift; if "$@" >/dev/null 2>&1; then __fail "$label"; else __pass "$label"; fi; }
__wait_for() { local tries="$1"; shift; local n; for ((n=0; n<tries; n++)); do "$@" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
mkdir -p "${TMPDIR:-/tmp}/${PROJECT_ORG}"
TEST_TMP="$(mktemp -d "${TMPDIR:-/tmp}/${PROJECT_ORG}/${INTERNAL_NAME}-XXXXXX")"
chmod 700 "$TEST_TMP"
DEBUG_PID=""
__stop_debug_server() {
  if [[ -n "$DEBUG_PID" ]] && kill -0 "$DEBUG_PID" 2>/dev/null; then
    kill "$DEBUG_PID" 2>/dev/null || true
    wait "$DEBUG_PID" 2>/dev/null || true
  fi
}
trap '__stop_debug_server; rm -r -- "$TEST_TMP"' EXIT INT TERM
CONFIG_FILE="/etc/${INTERNAL_ORG}/${INTERNAL_NAME}/server.yml"
DATA_ROOT="/var/lib/${INTERNAL_ORG}/${INTERNAL_NAME}"
CONF_ROOT="/etc/${INTERNAL_ORG}/${INTERNAL_NAME}"
__port() { awk '/^server:/ {s=1; next} /^[^[:space:]#]/ {s=0} s && /^[[:space:]]+port:/ {v=$2; gsub(/[^0-9,]/, "", v); sub(/,.*/, "", v); print v; exit}' "$CONFIG_FILE"; }
__api() { printf 'http://127.0.0.1:%s/api/v1/server/healthz' "$(__port)"; }
__healthz() { curl -q -LSsf --max-time 10 -H 'Accept: application/json' "$(__api)"; }
__healthz_up() { __healthz | jq -e '.status' >/dev/null; }
__overlay() { __healthz | jq -r ".features.$1.$2"; }
if [[ "$INIT_MODE" == systemd ]]; then
  UNIT_FILE="/etc/systemd/system/${INTERNAL_NAME}.service"
  __svc_active() { systemctl is-active --quiet "$INTERNAL_NAME"; }
  __svc_enabled() { systemctl is-enabled --quiet "$INTERNAL_NAME"; }
  __svc_pid() { systemctl show -p MainPID --value "$INTERNAL_NAME"; }
else
  UNIT_FILE="/etc/init.d/${INTERNAL_NAME}"
  __svc_active() { rc-service "$INTERNAL_NAME" status 2>&1 | grep -q -- started; }
  __svc_enabled() { rc-update show default | grep -qw -- "$INTERNAL_NAME"; }
  __svc_pid() { cat "/var/run/${INTERNAL_ORG}/${INTERNAL_NAME}/${INTERNAL_NAME}.pid"; }
fi
__svc_stopped() { ! __svc_active; }
REMOTE_LIB_EOF
)

REMOTE_MAIN=$(
  cat <<'REMOTE_MAIN_EOF'
echo "=== $INIT_MODE init identity ==="
if [[ "$INIT_MODE" == systemd ]]; then
  __check 'PID 1 is systemd' test "$(cat /proc/1/comm)" = systemd
else
  __check 'OpenRC is running' test -d /run/openrc
  __check 'systemd is not running' test ! -d /run/systemd/system
fi

"$PROJECT_NAME" --version
"$PROJECT_NAME" --help
__check 'server binary exists' test -x "/usr/local/bin/$PROJECT_NAME"
SETUP_TOKEN="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
printf '%s' "$SETUP_TOKEN" | sha256sum | awk '{print $1}' >"$CONF_ROOT/setup_token.txt"
chown "$INTERNAL_NAME:$INTERNAL_NAME" "$CONF_ROOT/setup_token.txt"
chmod 600 "$CONF_ROOT/setup_token.txt"
"$PROJECT_NAME" --service --install
__check 'service file installed' test -f "$UNIT_FILE"
if [[ "$INIT_MODE" == openrc ]]; then
  __check 'OpenRC script uses openrc-run' grep -q -- '^#!/sbin/openrc-run' "$UNIT_FILE"
  __check 'OpenRC script is executable' test -x "$UNIT_FILE"
  __check_not 'OpenRC script is not SysV' grep -q -- 'BEGIN INIT INFO' "$UNIT_FILE"
fi
__check 'service enabled at boot' __svc_enabled
__check 'service active after install' __wait_for 30 __svc_active
__check 'health answers after install' __wait_for 60 __healthz_up
__check 'service account exists' getent passwd "$INTERNAL_NAME"
__check 'server process runs as service account' test "$(stat -c %U "/proc/$(__svc_pid)")" = "$INTERNAL_NAME"

OLD_PID="$(__svc_pid)"
"$PROJECT_NAME" --service restart
__check 'service active after restart' __wait_for 30 __svc_active
__check 'health answers after restart' __wait_for 60 __healthz_up
__check 'restart replaced the process' test "$(__svc_pid)" != "$OLD_PID"
"$PROJECT_NAME" --service stop
__check 'service stopped' __wait_for 30 __svc_stopped
__check_not 'health is down while stopped' curl -q -LSsf --max-time 3 "$(__api)"
"$PROJECT_NAME" --service start
__check 'service active after start' __wait_for 30 __svc_active
__check 'health answers after start' __wait_for 60 __healthz_up

printf '%s\n' '=== API and frontend smoke checks ==='
curl -q -LSsf -H 'Accept: application/json' "$(__api)" | jq -e '.status' >/dev/null || __fail 'health JSON'
curl -q -LSsf -H 'Accept: text/plain' "$(__api)" | grep -q -- '^status: ' || __fail 'health text'
curl -q -LSsf -H 'Accept: text/html' "http://127.0.0.1:$(__port)/server/healthz" | grep -qi -- '<!doctype html>' || __fail 'health HTML'
curl -q -LSsf "http://127.0.0.1:$(__port)/groups" | grep -qi -- '<!doctype html>' || __fail 'group list page'
curl -q -LSsf "http://127.0.0.1:$(__port)/server/help" | grep -qi -- '<!doctype html>' || __fail 'server help page'
SLASH_STATUS="$(curl -q -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$(__port)/api/v1/")"
[[ "$SLASH_STATUS" == 301 ]] || __fail "API trailing slash returned $SLASH_STATUS"

printf '%s\n' '=== Setup, login, admin and CLI ==='
if [[ -z "$SETUP_TOKEN" ]]; then __fail 'setup token is available'; else
  SETUP_PASSWORD="Test-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
  COOKIE_JAR="$TEST_TMP/setup-cookies"
  curl -q -LSsf -c "$COOKIE_JAR" "http://127.0.0.1:$(__port)/server/administration/setup" > "$TEST_TMP/setup.html"
  CSRF="$(sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' "$TEST_TMP/setup.html" | head -n 1)"
  if [[ -z "$CSRF" ]]; then __fail 'setup page has CSRF token'; else
    SETUP_STATUS="$(curl -q -s -o /dev/null -w '%{http_code}' -b "$COOKIE_JAR" -c "$COOKIE_JAR" --data-urlencode "csrf_token=$CSRF" --data-urlencode "setup_token=$SETUP_TOKEN" "http://127.0.0.1:$(__port)/server/administration/setup")"
    [[ "$SETUP_STATUS" == 200 ]] || __fail "setup token validation returned $SETUP_STATUS"
    SETUP_API="http://127.0.0.1:$(__port)/api/v1/server/administration/setup"
    curl -q --fail --silent --show-error -H "Authorization: Bearer $SETUP_TOKEN" -H 'Content-Type: application/json' -d "{\"username\":\"steward\",\"email\":\"admin@example.test\",\"password\":\"$SETUP_PASSWORD\",\"password_confirm\":\"$SETUP_PASSWORD\"}" "$SETUP_API/account" >/dev/null || __fail 'administrator account setup'
    curl -q --fail --silent --show-error -H "Authorization: Bearer $SETUP_TOKEN" -H 'Content-Type: application/json' -d '{}' "$SETUP_API/token" >/dev/null || __fail 'administrator API token setup'
    curl -q --fail --silent --show-error -H "Authorization: Bearer $SETUP_TOKEN" -H 'Content-Type: application/json' -d '{"app_name":"usenexus","fqdn":"localhost","mode":"production","timezone":"UTC"}' "$SETUP_API/config" >/dev/null || __fail 'server configuration setup'
    curl -q --fail --silent --show-error -H "Authorization: Bearer $SETUP_TOKEN" -H 'Content-Type: application/json' -d '{"enable_totp":false}' "$SETUP_API/security" >/dev/null || __fail 'server security setup'
    curl -q --fail --silent --show-error -H "Authorization: Bearer $SETUP_TOKEN" -H 'Content-Type: application/json' -d '{"ssl_enabled":false,"users_enabled":false}' "$SETUP_API/services" >/dev/null || __fail 'optional services setup'
    curl -q --fail --silent --show-error -X POST -H "Authorization: Bearer $SETUP_TOKEN" "$SETUP_API/complete" >/dev/null || __fail 'setup completion'
    unset SETUP_TOKEN
  fi
  LOGIN_JAR="$TEST_TMP/login-cookies"
  curl -q -LSsf -c "$LOGIN_JAR" "http://127.0.0.1:$(__port)/server/auth/login?admin=1" > "$TEST_TMP/login.html"
  LOGIN_CSRF="$(sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' "$TEST_TMP/login.html" | head -n 1)"
  LOGIN_STATUS="$(curl -q -s -o /dev/null -w '%{http_code}' -b "$LOGIN_JAR" -c "$LOGIN_JAR" --data-urlencode "csrf_token=$LOGIN_CSRF" --data-urlencode 'username=steward' --data-urlencode "password=$SETUP_PASSWORD" "http://127.0.0.1:$(__port)/server/auth/login?admin=1")"
  [[ "$LOGIN_STATUS" == 303 ]] || __fail "admin login returned $LOGIN_STATUS"
  unset SETUP_PASSWORD
  curl -q -LSsf -b "$LOGIN_JAR" "http://127.0.0.1:$(__port)/server/administration" | grep -q -- 'Server administration' || __fail 'admin dashboard renders'
fi
if [[ -x "/usr/local/bin/${PROJECT_NAME}-cli" ]]; then
  "${PROJECT_NAME}-cli" --version
  "${PROJECT_NAME}-cli" --help
  cp "/usr/local/bin/${PROJECT_NAME}-cli" "$TEST_TMP/renamed-cli"
  chmod +x "$TEST_TMP/renamed-cli"
  "$TEST_TMP/renamed-cli" --help 2>&1 | grep -q -- renamed-cli || __fail 'CLI rename is reflected in help'
fi
cp "/usr/local/bin/$PROJECT_NAME" "$TEST_TMP/renamed-server"
chmod +x "$TEST_TMP/renamed-server"
"$TEST_TMP/renamed-server" --help 2>&1 | grep -q -- renamed-server || __fail 'server rename is reflected in help'

printf '%s\n' '=== Operator-token route authentication ==='
mkdir -p "$TEST_TMP/debug-config" "$TEST_TMP/debug-data" "$TEST_TMP/debug-cache" "$TEST_TMP/debug-log" "$TEST_TMP/debug-backup"
NNTP_PORT=0 NNTPS_PORT=0 SMTP_MX_PORT=0 SMTP_SUBMISSION_PORT=0 SMTP_SMTPS_PORT=0 \
"$PROJECT_NAME" --config "$TEST_TMP/debug-config" --data "$TEST_TMP/debug-data" \
  --cache "$TEST_TMP/debug-cache" --log "$TEST_TMP/debug-log" --backup "$TEST_TMP/debug-backup" \
  --address 127.0.0.1 --port 64581 --debug \
  >"$TEST_TMP/debug-server.log" 2>&1 &
DEBUG_PID=$!
DEBUG_URL='http://127.0.0.1:64581/debug/config'
for _ in {1..30}; do
  DEBUG_STATUS="$(curl -q -s -o /dev/null -w '%{http_code}' --max-time 3 "$DEBUG_URL" || true)"
  [[ "$DEBUG_STATUS" == 401 ]] && break
  sleep 1
done
[[ "$DEBUG_STATUS" == 401 ]] || __fail "debug route without Authorization returned HTTP $DEBUG_STATUS"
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
[[ -n "$OPERATOR_TOKEN" ]] || __fail 'operator token was not found in secrets.yml'
__check_debug_status() {
  local route="$1" expected="$2"
  shift 2
  local status
  status="$(curl -q -s -o /dev/null -w '%{http_code}' "$@")"
  [[ "$status" == "$expected" ]] || __fail "$route returned HTTP $status, expected $expected"
  __pass "$route returned HTTP $status"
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
  __check_debug_status "$debug_route" 401 "${debug_method_args[@]}" "$debug_route_url"
  __check_debug_status "$debug_route" 401 "${debug_method_args[@]}" -H 'Authorization: Bearer wrong_token' "$debug_route_url"
  __check_debug_status "$debug_route" 403 "${debug_method_args[@]}" -H 'Authorization: Bearer own_test_owner_token' "$debug_route_url"
  __check_debug_status "$debug_route" "$debug_expected_status" "${debug_method_args[@]}" -H "Authorization: Bearer $OPERATOR_TOKEN" "$debug_route_url"
  __check_debug_status "$debug_route" 401 "${debug_method_args[@]}" "$debug_route_url${debug_query_separator}token=$OPERATOR_TOKEN"
done
unset OPERATOR_TOKEN
__stop_debug_server
DEBUG_PID=""

printf '%s\n' '=== Tor hidden service ==='
__check 'Tor binary is installed' command -v tor
__check 'Tor feature is enabled' test "$(__overlay tor enabled)" = true
case "$(__overlay tor status)" in disabled|starting|healthy|unavailable) __pass 'Tor status uses contract value' ;; *) __fail 'Tor status is invalid' ;; esac
for _ in $(seq 1 "${TOR_WAIT:-300}"); do [[ "$(__overlay tor status)" == healthy ]] && break; sleep 1; done
if [[ "$(__overlay tor status)" == healthy ]]; then
  [[ "$(__overlay tor hostname)" =~ ^[a-z2-7]{56}\.onion$ ]] || __fail 'Tor hostname is v3 onion address'
  __check 'Tor is running' test "$(__overlay tor running)" = true
  __check 'Tor health check is ok' test "$(__healthz | jq -r '.checks.tor')" = ok
  __check 'Tor hostname is persisted' test -s "$DATA_ROOT/tor/site/hostname"
  for d in "$CONF_ROOT/tor" "$DATA_ROOT/tor" "$DATA_ROOT/tor/site"; do __check "$d has mode 700" test "$(stat -c %a "$d")" = 700; done
elif [[ "${REQUIRE_OVERLAY:-0}" == 1 ]]; then
  __fail "Tor did not bootstrap within ${TOR_WAIT:-300}s"
else
  printf 'SKIP: Tor did not bootstrap within %ss; checking contract status\n' "${TOR_WAIT:-300}" >&2
  case "$(__overlay tor status)" in starting) __check 'starting Tor check is ok' test "$(__healthz | jq -r '.checks.tor')" = ok ;; unavailable) __check 'unavailable Tor check is degraded' test "$(__healthz | jq -r '.checks.tor')" = degraded ;; *) __fail 'Tor status is valid without bootstrap' ;; esac
fi
__healthz | grep -Eq -- '/(etc|var|home|config|data)/' && __fail 'health response does not expose filesystem paths' || __pass 'health response does not expose filesystem paths'
TOR_BIN="$(command -v tor)"
mv "$TOR_BIN" "${TOR_BIN}.hidden"
"$PROJECT_NAME" --service restart
__wait_for 60 __healthz_up || __fail 'health answers after disabling Tor'
__check 'Tor is disabled without binary' test "$(__overlay tor enabled)" = false
__check 'Tor hostname is empty without binary' test -z "$(__overlay tor hostname)"
__check 'Tor check is omitted without binary' test "$(__healthz | jq '(.checks | has("tor"))')" = false
mv "${TOR_BIN}.hidden" "$TOR_BIN"
"$PROJECT_NAME" --service restart
__wait_for 60 __healthz_up || __fail 'health answers after restoring Tor'

printf '%s\n' '=== I2P system-container default and opt-in ==='
__check 'i2pd binary is installed' command -v i2pd
__check 'server config is private' test "$(stat -c %a "$CONF_ROOT/server.yml")" = 600
__check 'I2P is disabled by default' test "$(__overlay i2p enabled)" = false
__check 'I2P status is disabled by default' test "$(__overlay i2p status)" = disabled
__check 'I2P check is omitted by default' test "$(__healthz | jq '(.checks | has("i2p"))')" = false
mkdir -p "$CONF_ROOT/server.d"
printf 'server:\n  i2p:\n    enabled: true\n' > "$CONF_ROOT/server.d/50-i2p.yml"
chown "$INTERNAL_NAME:$INTERNAL_NAME" "$CONF_ROOT/server.d" "$CONF_ROOT/server.d/50-i2p.yml"
chmod 700 "$CONF_ROOT/server.d"
chmod 600 "$CONF_ROOT/server.d/50-i2p.yml"
"$PROJECT_NAME" --service restart
__wait_for 60 __healthz_up || __fail 'health answers after enabling I2P'
__check 'I2P enabled by drop-in' test "$(__overlay i2p enabled)" = true
__check 'I2P provider is i2pd' test "$(__overlay i2p provider)" = i2pd
case "$(__overlay i2p status)" in starting|healthy|unavailable) __pass 'I2P status uses contract value' ;; *) __fail 'I2P status is invalid while enabled' ;; esac
for _ in $(seq 1 "${I2P_WAIT:-600}"); do [[ "$(__overlay i2p status)" == healthy ]] && break; sleep 1; done
if [[ "$(__overlay i2p status)" == healthy ]]; then
  [[ "$(__overlay i2p hostname)" =~ ^[a-z2-7]{52}\.b32\.i2p$ ]] || __fail 'I2P hostname is a b32 address'
  __check 'I2P is running' test "$(__overlay i2p running)" = true
  __check 'I2P health check is ok' test "$(__healthz | jq -r '.checks.i2p')" = ok
  __check 'I2P destination is persisted' find "$DATA_ROOT/i2p/site" -type f -size +0
elif [[ "${REQUIRE_OVERLAY:-0}" == 1 ]]; then
  __fail "I2P did not bootstrap within ${I2P_WAIT:-600}s"
else
  printf 'SKIP: I2P did not bootstrap within %ss; checking contract status\n' "${I2P_WAIT:-600}" >&2
fi
__healthz | grep -Eq -- '/(etc|var|home|config|data)/' && __fail 'health response does not expose filesystem paths' || __pass 'health response does not expose filesystem paths'
I2PD_BIN="$(command -v i2pd)"
mv "$I2PD_BIN" "${I2PD_BIN}.hidden"
"$PROJECT_NAME" --service restart
__wait_for 60 __healthz_up || __fail 'health answers after disabling I2P provider'
__check 'I2P disabled without provider' test "$(__overlay i2p enabled)" = false
__check 'I2P reports no provider' test "$(__overlay i2p provider)" = none
__check 'I2P check is omitted without provider' test "$(__healthz | jq '(.checks | has("i2p"))')" = false
mv "${I2PD_BIN}.hidden" "$I2PD_BIN"
rm -f "$CONF_ROOT/server.d/50-i2p.yml"
"$PROJECT_NAME" --service restart
__wait_for 60 __healthz_up || __fail 'health answers after restoring I2P provider'

[[ "$FAILURES" -eq 0 ]] || { printf '%s checks failed\n' "$FAILURES" >&2; exit 1; }
REMOTE_MAIN_EOF
)

REMOTE_AFTER=$(
  cat <<'REMOTE_AFTER_EOF'
echo "=== $INIT_MODE boot persistence ==="
__check 'service still enabled after reboot' __svc_enabled
__check 'service active after reboot' __wait_for 120 __svc_active
__check 'health answers after reboot' __wait_for 120 __healthz_up
"$PROJECT_NAME" --service --disable
__check_not 'service not enabled after disable' __svc_enabled
__check 'service stopped after disable' __wait_for 30 __svc_stopped
__check 'service file kept after disable' test -f "$UNIT_FILE"
"$PROJECT_NAME" --service --install
__check 'service enabled after reinstall' __svc_enabled
__check 'service active after reinstall' __wait_for 30 __svc_active
__check 'health answers after reinstall' __wait_for 60 __healthz_up
printf 'y\n' | "$PROJECT_NAME" --service --uninstall
__check_not 'service file removed after uninstall' test -e "$UNIT_FILE"
__check_not 'service not enabled after uninstall' __svc_enabled
__check 'service not active after uninstall' __wait_for 30 __svc_stopped
__check_not 'data directory removed after uninstall' test -d "$DATA_ROOT"
[[ "$FAILURES" -eq 0 ]] || { printf '%s checks failed\n' "$FAILURES" >&2; exit 1; }
REMOTE_AFTER_EOF
)

__iexec() {
  local seconds="$1" container="$2"
  shift 2
  timeout "$seconds" incus exec "$container" -- "$@"
}
__remote() {
  local container="$1" init="$2"
  shift 2
  printf '%s\n' "$@" | timeout "$INCUS_RUN_TIMEOUT" incus exec "$container" -- env \
    INIT_MODE="$init" PROJECT_NAME="$PROJECT_NAME" PROJECT_ORG="$PROJECT_ORG" \
    INTERNAL_NAME="$INTERNAL_NAME" INTERNAL_ORG="$INTERNAL_ORG" \
    REQUIRE_OVERLAY="${REQUIRE_OVERLAY:-0}" TOR_WAIT="${TOR_WAIT:-300}" I2P_WAIT="${I2P_WAIT:-600}" bash -s
}
__wait_boot() {
  local container="$1" init="$2" i state
  for ((i = 0; i < 60; i++)); do
    __iexec "$INCUS_OP_TIMEOUT" "$container" true 2>/dev/null && break
    sleep 1
  done
  if [[ "$init" == systemd ]]; then
    for ((i = 0; i < 90; i++)); do
      state="$(__iexec "$INCUS_OP_TIMEOUT" "$container" systemctl is-system-running 2>/dev/null || true)"
      [[ -n "$state" && "$state" != starting ]] && break
      sleep 1
    done
  else
    for ((i = 0; i < 60; i++)); do
      __iexec "$INCUS_OP_TIMEOUT" "$container" test -d /run/openrc 2>/dev/null && break
      sleep 1
    done
  fi
  for ((i = 0; i < 60; i++)); do
    __iexec "$INCUS_OP_TIMEOUT" "$container" sh -c 'ip route | grep "^default" >/dev/null' 2>/dev/null && break
    sleep 1
  done
}
__run_mode() {
  local init="$1" image container
  if [[ "$init" == systemd ]]; then image="$INCUS_IMAGE_SYSTEMD"; else image="$INCUS_IMAGE_OPENRC"; fi
  container="${CONTAINER_PREFIX}-${init}"
  CONTAINERS+=("$container")
  printf '%s: launching %s container %s\n' "$SCRIPT_NAME" "$init" "$container"
  timeout "$INCUS_INSTALL_TIMEOUT" incus launch "$image" "$container" \
    -c limits.cpu="$INCUS_CPUS" -c limits.memory="$INCUS_MEM" -c limits.cpu.priority="$INCUS_CPU_PRIORITY"
  __wait_boot "$container" "$init"
  if [[ "$init" == systemd ]]; then
    __iexec "$INCUS_INSTALL_TIMEOUT" "$container" bash -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq bash curl jq file tor i2pd tzdata ca-certificates' >/dev/null
    __iexec "$INCUS_OP_TIMEOUT" "$container" systemctl disable --now tor.service tor@default.service i2pd.service 2>/dev/null || true
  else
    __iexec "$INCUS_INSTALL_TIMEOUT" "$container" sh -c 'apk add --no-cache bash curl jq file tor i2pd tzdata ca-certificates' >/dev/null
    __iexec "$INCUS_OP_TIMEOUT" "$container" sh -c 'rc-service tor stop; rc-service i2pd stop; rc-update del tor; rc-update del i2pd' 2>/dev/null || true
  fi
  incus file push "$BIN_DIR/$PROJECT_NAME" "$container/usr/local/bin/"
  __iexec "$INCUS_OP_TIMEOUT" "$container" chmod +x "/usr/local/bin/$PROJECT_NAME"
  if [[ -x "$BIN_DIR/${PROJECT_NAME}-cli" ]]; then
    incus file push "$BIN_DIR/${PROJECT_NAME}-cli" "$container/usr/local/bin/"
    __iexec "$INCUS_OP_TIMEOUT" "$container" chmod +x "/usr/local/bin/${PROJECT_NAME}-cli"
  fi
  __remote "$container" "$init" "$REMOTE_LIB" "$REMOTE_MAIN"
  printf '%s: rebooting %s container %s\n' "$SCRIPT_NAME" "$init" "$container"
  timeout "$INCUS_OP_TIMEOUT" incus restart "$container"
  __wait_boot "$container" "$init"
  __remote "$container" "$init" "$REMOTE_LIB" "$REMOTE_AFTER"
}
for init in $MODES; do __run_mode "$init"; done
printf '%s: Incus checks passed (%s)\n' "$SCRIPT_NAME" "$MODES"
