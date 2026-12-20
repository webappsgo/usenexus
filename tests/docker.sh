#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_NAME="$(basename "$0")"
PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT_NAME="$(sed -n 's/^project_name:[[:space:]]*//p' "$PROJECT_ROOT/IDEA.md" | head -n 1 | tr -d '[:space:]')"
PROJECT_ORG="$(sed -n 's/^project_org:[[:space:]]*//p' "$PROJECT_ROOT/IDEA.md" | head -n 1 | tr -d '[:space:]')"
INTERNAL_NAME="$(sed -n 's/^internal_name:[[:space:]]*//p' "$PROJECT_ROOT/IDEA.md" | head -n 1 | tr -d '[:space:]')"
[[ -n "$PROJECT_NAME" && -n "$PROJECT_ORG" && -n "$INTERNAL_NAME" ]] || {
  printf '%s: project identity is missing from IDEA.md\n' "$SCRIPT_NAME" >&2
  exit 1
}

TMP_ROOT="${TMPDIR:-/tmp}/$PROJECT_ORG"
PROJECT_TMP_DIR=""
TEST_DIR=""
CONTAINER_NAME=""
NETWORK_NAME=""

__cleanup() {
  local status=$?
  trap - EXIT INT TERM
  if [[ -n "$CONTAINER_NAME" ]]; then
    docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
  fi
  if [[ -n "$NETWORK_NAME" ]]; then
    docker network rm "$NETWORK_NAME" >/dev/null 2>&1 || true
  fi
  if [[ -n "$TEST_DIR" && -d "$TEST_DIR" ]]; then
    rm -r -- "$TEST_DIR"
  fi
  exit "$status"
}

__fail() {
  printf '%s: %s\n' "$SCRIPT_NAME" "$1" >&2
  exit 1
}

__random_suffix() {
  od -An -N4 -tx1 /dev/urandom | tr -d ' \n'
}

trap __cleanup EXIT INT TERM

command -v docker >/dev/null 2>&1 || __fail "Docker is required"
mkdir -p "$TMP_ROOT"
TEST_DIR="$(mktemp -d "$TMP_ROOT/$INTERNAL_NAME-XXXXXX")"
chmod 700 "$TEST_DIR"
PROJECT_TMP_DIR="$TEST_DIR"
BIN_DIR="$PROJECT_TMP_DIR/go/bin"
RELEASE_DIR="$PROJECT_TMP_DIR/go/release"
CACHE_ROOT="${TMPDIR:-$HOME/.local/tmp}/$PROJECT_ORG/$INTERNAL_NAME/go"
GO_CACHE="${GO_CACHE:-$CACHE_ROOT/mod}"
GO_BUILD="${GO_BUILD:-$CACHE_ROOT/build}"
mkdir -p "$BIN_DIR" "$GO_CACHE" "$GO_BUILD" "$RELEASE_DIR"

printf '%s: building host-platform server and CLI in the Go toolchain container\n' "$SCRIPT_NAME"
bash "$PROJECT_ROOT/tests/build-test-binaries.sh" "$BIN_DIR" "$PROJECT_TMP_DIR" "$GO_CACHE" "$GO_BUILD"
[[ -x "$BIN_DIR/$PROJECT_NAME" ]] || __fail "server binary was not built"
[[ -x "$BIN_DIR/$PROJECT_NAME-cli" ]] || __fail "CLI binary was not built"

SUFFIX="$(__random_suffix)"
CONTAINER_NAME="$PROJECT_NAME-$SUFFIX"
SUFFIX="$(__random_suffix)"
NETWORK_NAME="$PROJECT_NAME-test-$SUFFIX"

cat >"$TEST_DIR/check.sh" <<'CHECK_SCRIPT'
#!/usr/bin/env bash
set -Eeuo pipefail

__fail() {
  printf 'docker test: %s\n' "$1" >&2
  exit 1
}

trap 'status=$?; line=${BASH_LINENO[0]:-$LINENO}; printf "docker test: command failed on line %s (exit %s)\n" "$line" "$status" >&2; exit "$status"' ERR

curl() {
  command curl --max-time 10 "$@"
}

SERVER_PID=""
__stop_server() {
  if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
    kill "$SERVER_PID" 2>/dev/null || true
    for _ in {1..10}; do
      kill -0 "$SERVER_PID" 2>/dev/null || break
      sleep 1
    done
    kill -KILL "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
}
trap __stop_server EXIT INT TERM

SERVER="/test/go/bin/usenexus"
CLI="/test/go/bin/usenexus-cli"
chmod +x "$SERVER" "$CLI"

printf '%s\n' '=== Version and help ==='
SERVER_VERSION="$("$SERVER" --version)"
grep -q -- '^usenexus ' <<<"$SERVER_VERSION"
"$SERVER" --help > /test/server-help.txt 2>&1
grep -q -- '-port' /test/server-help.txt
CLI_VERSION="$("$CLI" --version)"
grep -q -- '^usenexus-cli ' <<<"$CLI_VERSION"
"$CLI" --help > /test/cli-help.txt
grep -q -- 'status' /test/cli-help.txt

printf '%s\n' '=== Binary information and rename ==='
file "$SERVER" | grep -q -- 'ELF'
file "$CLI" | grep -q -- 'ELF'
cp "$SERVER" /test/renamed-server
cp "$CLI" /test/renamed-cli
chmod +x /test/renamed-server /test/renamed-cli
/test/renamed-server --help > /test/renamed-server-help.txt 2>&1
/test/renamed-cli --help > /test/renamed-cli-help.txt
grep -q -- 'renamed-server' /test/renamed-server-help.txt
grep -q -- 'renamed-cli' /test/renamed-cli-help.txt

printf '%s\n' '=== Start server ==='
chmod 711 /test
mkdir -p /test/config/server.d
cat >/test/config/server.d/90-test-overlay.yml <<'OVERLAY_CONFIG'
server:
  security:
    allowlist:
      - cidr: 127.0.0.1/32
        description: Integration test client
  rate_limit:
    read: { requests: 1000, window: 60 }
    write: { requests: 1000, window: 60 }
    health: { requests: 1000, window: 60 }
    strict: { requests: 1000, window: 60 }
    auth_failures: { requests: 1000, window: 60 }
    global_burst: 2000
  tor:
    expose: true
  i2p:
    expose: true
OVERLAY_CONFIG
chmod 700 /test/config/server.d
chmod 600 /test/config/server.d/90-test-overlay.yml
SETUP_TOKEN="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
printf '%s' "$SETUP_TOKEN" | sha256sum | awk '{print $1}' >/test/config/setup_token.txt
chmod 600 /test/config/setup_token.txt
NNTP_PORT=0 NNTPS_PORT=0 SMTP_MX_PORT=0 SMTP_SUBMISSION_PORT=0 SMTP_SMTPS_PORT=0 \
"$SERVER" --config /test/config --data /test/data --cache /test/cache \
  --log /test/log --backup /test/backup --address 0.0.0.0 --port 64580 \
  --debug > /test/server.log 2>&1 &
SERVER_PID=$!
BASE_URL='http://127.0.0.1:64580'
READY=0
for _ in {1..30}; do
  if curl -q --fail --silent -H 'Accept: application/json' "$BASE_URL/api/v1/server/healthz" >/test/health.json; then
    READY=1
    break
  fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then
    {
      tail -n 24 /test/server.log \
        | grep -ivE -- '(token|password|secret|credential)' \
        | sed -E 's#(/test/[^[:space:]]*)#[test-path]#g; s/[[:alnum:]_-]{24,}/[redacted]/g; s/[[:alnum:]._%+-]+@[[:alnum:].-]+/[email]/g; s/([0-9]{1,3}\.){3}[0-9]{1,3}/[ip]/g'
    } >&2 || true
    __fail 'server exited before HTTP health became ready'
  fi
  sleep 1
done
[[ "$READY" -eq 1 ]] || __fail 'HTTP health endpoint did not become ready'
jq -e '.status == "healthy" or .status == "degraded"' /test/health.json >/dev/null

printf '%s\n' '=== Operator-token route authentication ==='
OPERATOR_TOKEN="$(awk '
  /^server:/ { in_server=1; next }
  /^[^[:space:]#]/ { in_server=0 }
  in_server && /^[[:space:]]+token:[[:space:]]*/ {
    sub(/^[[:space:]]+token:[[:space:]]*/, "")
    gsub(/^\047|\047$|^\"|\"$/, "")
    print
    exit
  }
' /test/config/secrets.yml)"
[[ -n "$OPERATOR_TOKEN" ]] || __fail 'operator token was not found in secrets.yml'
__check_debug_status() {
  local route="$1" expected="$2"
  shift 2
  local status
  status="$(curl -q --silent --output /dev/null --write-out '%{http_code}' "$@")"
  [[ "$status" == "$expected" ]] || __fail "$route returned HTTP $status, expected $expected"
  printf 'PASS: %s returned HTTP %s\n' "$route" "$status"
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
  debug_route_url="$BASE_URL$debug_route"
  debug_query_separator='?'
  [[ "$debug_route_url" == *\?* ]] && debug_query_separator='&'
  __check_debug_status "$debug_route" 401 "${debug_method_args[@]}" "$debug_route_url"
  __check_debug_status "$debug_route" 401 "${debug_method_args[@]}" -H 'Authorization: Bearer wrong_token' "$debug_route_url"
  __check_debug_status "$debug_route" 403 "${debug_method_args[@]}" -H 'Authorization: Bearer own_test_owner_token' "$debug_route_url"
  __check_debug_status "$debug_route" "$debug_expected_status" "${debug_method_args[@]}" -H "Authorization: Bearer $OPERATOR_TOKEN" "$debug_route_url"
  __check_debug_status "$debug_route" 401 "${debug_method_args[@]}" "$debug_route_url${debug_query_separator}token=$OPERATOR_TOKEN"
done
unset OPERATOR_TOKEN

printf '%s\n' '=== Tor and I2P health ==='
jq -e '.features.tor.enabled == true and (.features.tor.status == "starting" or .features.tor.status == "healthy" or .features.tor.status == "unavailable")' /test/health.json >/dev/null || __fail 'Tor health fields do not match the contract'
jq -e '.features.i2p.enabled == true and .features.i2p.provider == "i2pd" and (.features.i2p.status == "starting" or .features.i2p.status == "healthy" or .features.i2p.status == "unavailable")' /test/health.json >/dev/null || __fail 'I2P health fields do not match the application-container contract'
__wait_overlay() {
  local feature="$1" wait_seconds="$2" attempt
  local status
  for ((attempt = 0; attempt < wait_seconds; attempt++)); do
    curl -q --fail --silent --max-time 5 -H 'Accept: application/json' "$BASE_URL/api/v1/server/healthz" > /test/health.json || true
    status="$(jq -r ".features.$feature.status" /test/health.json 2>/dev/null || true)"
    [[ "$status" == healthy ]] && return 0
    [[ "$status" == unavailable ]] && return 2
    sleep 1
  done
  return 1
}
if __wait_overlay tor "${TOR_WAIT:-300}"; then
  jq -e '.features.tor.running == true and (.features.tor.hostname | test("^[a-z2-7]{56}\\.onion$")) and .checks.tor == "ok"' /test/health.json >/dev/null || __fail 'Tor healthy response is incomplete'
else
  overlay_result=$?
  if [[ "${REQUIRE_OVERLAY:-0}" == 1 ]]; then
    if [[ "$overlay_result" == 2 ]]; then __fail 'Tor became unavailable before bootstrapping'; fi
    __fail "Tor did not bootstrap within ${TOR_WAIT:-300}s"
  fi
  if [[ "$overlay_result" == 2 ]]; then
    printf 'SKIP: Tor is unavailable; contract status was checked\n' >&2
  else
    printf 'SKIP: Tor did not bootstrap within %ss; contract status was checked\n' "${TOR_WAIT:-300}" >&2
  fi
fi
if __wait_overlay i2p "${I2P_WAIT:-600}"; then
  jq -e '.features.i2p.running == true and (.features.i2p.hostname | test("^[a-z2-7]{52}\\.b32\\.i2p$")) and .checks.i2p == "ok"' /test/health.json >/dev/null || __fail 'I2P healthy response is incomplete'
else
  overlay_result=$?
  if [[ "${REQUIRE_OVERLAY:-0}" == 1 ]]; then
    if [[ "$overlay_result" == 2 ]]; then __fail 'I2P became unavailable before bootstrapping'; fi
    __fail "I2P did not bootstrap within ${I2P_WAIT:-600}s"
  fi
  if [[ "$overlay_result" == 2 ]]; then
    printf 'SKIP: I2P is unavailable; contract status was checked\n' >&2
  else
    printf 'SKIP: I2P did not bootstrap within %ss; contract status was checked\n' "${I2P_WAIT:-600}" >&2
  fi
fi
if grep -Eq -- '/(etc|var|home|config|data)/' /test/health.json; then
  __fail 'health response exposes filesystem paths'
fi

printf '%s\n' '=== Health negotiation and server rendered pages ==='
curl -q --fail --silent --show-error -H 'Accept: text/plain' "$BASE_URL/server/healthz" > /test/health.txt
grep -Eq -- 'HEALTHY|DEGRADED|UNHEALTHY' /test/health.txt || __fail 'health frontend text response omitted the status banner'
grep -q -- 'Component checks' /test/health.txt || __fail 'health frontend text response omitted rendered page content'
if grep -q -- '<html' /test/health.txt; then __fail 'health frontend text response contains HTML markup'; fi
curl -q --fail --silent --show-error -H 'Accept: text/html' "$BASE_URL/server/healthz" > /test/health.html
grep -q -- '<!doctype html>' /test/health.html
curl -q --fail --silent --show-error -H 'Accept: text/html' "$BASE_URL/server/help" > /test/help.html
grep -q -- '<!doctype html>' /test/help.html
curl -q --fail --silent --show-error -H 'Accept: text/html' "$BASE_URL/groups" > /test/groups-before.html
grep -q -- '<!doctype html>' /test/groups-before.html
SLASH_STATUS="$(curl -q --silent --output /dev/null --write-out '%{http_code}' "$BASE_URL/api/v1/")"
[[ "$SLASH_STATUS" == 301 ]] || __fail "API root trailing slash returned HTTP $SLASH_STATUS"

printf '%s\n' '=== First administrator setup ==='
SETUP_PASSWORD="Test-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
COOKIE_JAR=/test/cookies.txt
curl -q --fail --silent --show-error -H 'Accept: text/html' -c "$COOKIE_JAR" "$BASE_URL/server/administration/setup" > /test/setup.html
grep -q -- 'name="setup_token"' /test/setup.html || __fail 'setup page did not include the setup-token form'
if grep -q -- 'name="csrf_token"' /test/setup.html; then __fail 'initial setup-token form issued CSRF state'; fi
SETUP_STATUS="$(curl -q --silent --output /test/setup-result.html --write-out '%{http_code}' \
  -b "$COOKIE_JAR" -c "$COOKIE_JAR" \
  --data-urlencode "setup_token=$SETUP_TOKEN" "$BASE_URL/server/administration/setup")"
[[ "$SETUP_STATUS" == 200 ]] || __fail "setup token validation returned HTTP $SETUP_STATUS"
CSRF="$(sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' /test/setup-result.html | head -n 1)"
[[ -n "$CSRF" ]] || __fail 'validated setup page did not include a CSRF token'
SETUP_API="$BASE_URL/api/v1/server/administration/setup"
curl -q --fail --silent --show-error -H "Authorization: Bearer $SETUP_TOKEN" -H 'Content-Type: application/json' -d "{\"username\":\"steward\",\"email\":\"admin@example.test\",\"password\":\"$SETUP_PASSWORD\",\"password_confirm\":\"$SETUP_PASSWORD\"}" "$SETUP_API/account" >/dev/null || __fail 'administrator account setup'
curl -q --fail --silent --show-error -H "Authorization: Bearer $SETUP_TOKEN" -H 'Content-Type: application/json' -d '{}' "$SETUP_API/token" >/dev/null || __fail 'administrator API token setup'
curl -q --fail --silent --show-error -H "Authorization: Bearer $SETUP_TOKEN" -H 'Content-Type: application/json' -d '{"app_name":"usenexus","fqdn":"localhost","mode":"production","timezone":"UTC"}' "$SETUP_API/config" >/dev/null || __fail 'server configuration setup'
curl -q --fail --silent --show-error -H "Authorization: Bearer $SETUP_TOKEN" -H 'Content-Type: application/json' -d '{"enable_totp":false}' "$SETUP_API/security" >/dev/null || __fail 'server security setup'
curl -q --fail --silent --show-error -H "Authorization: Bearer $SETUP_TOKEN" -H 'Content-Type: application/json' -d '{"ssl_enabled":false,"users_enabled":true}' "$SETUP_API/services" >/dev/null || __fail 'optional services setup'
curl -q --fail --silent --show-error -X POST -H "Authorization: Bearer $SETUP_TOKEN" "$SETUP_API/complete" >/dev/null || __fail 'setup completion'
unset SETUP_TOKEN
LOGIN_COOKIE_JAR=/test/login-cookies.txt
curl -q --fail --silent --show-error -H 'Accept: text/html' -c "$LOGIN_COOKIE_JAR" "$BASE_URL/server/auth/login?admin=1" > /test/login.html
LOGIN_CSRF="$(sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' /test/login.html | head -n 1)"
[[ -n "$LOGIN_CSRF" ]] || __fail 'administrator login page did not include a CSRF token'
LOGIN_STATUS="$(curl -q --silent --output /dev/null --write-out '%{http_code}' \
  -b "$LOGIN_COOKIE_JAR" -c "$LOGIN_COOKIE_JAR" \
  --data-urlencode "csrf_token=$LOGIN_CSRF" --data-urlencode 'username=steward' \
  --data-urlencode "password=$SETUP_PASSWORD" "$BASE_URL/server/auth/login?admin=1")"
[[ "$LOGIN_STATUS" == 303 ]] || __fail "administrator login returned HTTP $LOGIN_STATUS"
unset SETUP_PASSWORD
curl -q --fail --silent --show-error -H 'Accept: text/html' -b "$LOGIN_COOKIE_JAR" "$BASE_URL/server/administration" > /test/admin.html
grep -q -- 'Server administration' /test/admin.html || __fail 'administrator dashboard did not render'
ADMIN_CSRF="$(sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' /test/admin.html | head -n 1)"
[[ -n "$ADMIN_CSRF" ]] || __fail 'administrator dashboard did not include a CSRF token'
CREATE_STATUS="$(curl -q --silent --output /dev/null --write-out '%{http_code}' \
  -b "$LOGIN_COOKIE_JAR" -H 'Content-Type: application/json' -H "X-CSRF-Token: $ADMIN_CSRF" \
  --data '{"name":"comp.integration","description":"Integration group","visibility":"public","posting_policy":"open"}' \
  "$BASE_URL/api/v1/groups")"
[[ "$CREATE_STATUS" == 201 ]] || __fail "group creation returned HTTP $CREATE_STATUS"
curl -q --fail --silent --show-error -H 'Accept: text/html' "$BASE_URL/groups" > /test/groups.html
grep -q -- 'comp.integration' /test/groups.html || __fail 'created group was not rendered'
curl -q --fail --silent --show-error -H 'Accept: text/html' "$BASE_URL/groups/comp.integration/articles" > /test/archive.html
grep -q -- 'comp.integration archive' /test/archive.html || __fail 'group archive page did not render'

printf '%s\n' '=== User API token and authenticated CLI ==='
USER_PASSWORD="Reader-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
USER_COOKIE_JAR=/test/user-cookies.txt
REGISTER_PAGE_STATUS="$(curl -q --silent --show-error --output /test/register.html --write-out '%{http_code}' \
  -H 'Accept: text/html' -c "$USER_COOKIE_JAR" "$BASE_URL/server/auth/register")"
if [[ "$REGISTER_PAGE_STATUS" != 200 ]]; then
  REGISTER_PAGE_TITLE="$(sed -n 's/.*<title>\([^<]*\)<\/title>.*/\1/p' /test/register.html | head -n 1)"
  __fail "registration page returned HTTP $REGISTER_PAGE_STATUS (${REGISTER_PAGE_TITLE:-no page title})"
fi
USER_CSRF="$(sed -n '/action="\/server\/auth\/register"/,/<\/form>/s/.*name="csrf_token" value="\([^"]*\)".*/\1/p' /test/register.html | head -n 1)"
[[ -n "$USER_CSRF" ]] || __fail 'registration page did not include a CSRF token'
USER_COOKIE_CSRF="$(awk -F '\t' '$6 == "csrf_token" { print $7 }' "$USER_COOKIE_JAR")"
USER_COOKIE_SECURE="$(awk -F '\t' '$6 == "csrf_token" { print $4 }' "$USER_COOKIE_JAR")"
[[ "$USER_COOKIE_CSRF" == "$USER_CSRF" ]] || __fail 'registration CSRF cookie did not match the form token'
[[ "$USER_COOKIE_SECURE" != TRUE ]] || __fail 'registration CSRF cookie was Secure on the HTTP test connection'
REGISTER_STATUS="$(curl -q --silent --output /test/register-result.html --write-out '%{http_code}' \
  -b "$USER_COOKIE_JAR" -c "$USER_COOKIE_JAR" \
  --data-urlencode "csrf_token=$USER_CSRF" --data-urlencode 'username=reader' \
  --data-urlencode 'email=reader@example.test' --data-urlencode "password=$USER_PASSWORD" \
  --data-urlencode "password_confirm=$USER_PASSWORD" "$BASE_URL/server/auth/register")"
if [[ "$REGISTER_STATUS" != 303 ]]; then
  if grep -Fq -- 'The registration form expired. Reload and try again.' /test/register-result.html; then
    __fail "regular user registration rejected its CSRF form (HTTP $REGISTER_STATUS)"
  fi
  __fail "regular user registration returned HTTP $REGISTER_STATUS without the CSRF form error"
fi
USER_LOGIN_STATUS="$(curl -q --silent --show-error --output /test/user-login.json --write-out '%{http_code}' \
  -H 'Content-Type: application/json' \
  --data "{\"identifier\":\"reader\",\"password\":\"$USER_PASSWORD\"}" \
  "$BASE_URL/api/v1/server/auth/login")"
if [[ "$USER_LOGIN_STATUS" != 200 ]]; then
  USER_LOGIN_CODE="$(jq -r '.error.code // "unavailable"' /test/user-login.json 2>/dev/null || true)"
  __fail "regular user login returned HTTP $USER_LOGIN_STATUS (${USER_LOGIN_CODE:-unavailable})"
fi
USER_SESSION="$(jq -er '.data.token' /test/user-login.json)"
curl -q --fail --silent --show-error -H 'Content-Type: application/json' \
  -H "Authorization: Bearer $USER_SESSION" --data '{"name":"integration-cli","scope":"read-write"}' \
  "$BASE_URL/api/v1/users/tokens" > /test/user-token.json
USER_API_TOKEN="$(jq -er '.data.token | select(startswith("usr_"))' /test/user-token.json)"
unset USER_PASSWORD USER_SESSION

printf '%s\n' '=== CLI against live server ==='
export HOME=/test/home
mkdir -p "$HOME"
OPERATOR_TOKEN="$(awk '
  /^server:/ { in_server=1; next }
  /^[^[:space:]#]/ { in_server=0 }
  in_server && /^[[:space:]]+token:[[:space:]]*/ {
    sub(/^[[:space:]]+token:[[:space:]]*/, "")
    gsub(/^\047|\047$|^\"|\"$/, "")
    print
    exit
  }
' /test/config/secrets.yml)"
[[ -n "$OPERATOR_TOKEN" ]] || __fail 'operator token was not available for CLI checks'
"$CLI" --server "$BASE_URL" --config /test/cli.yml --token "$OPERATOR_TOKEN" --json status > /test/cli-status.json
jq -e '.status == "healthy" or .status == "degraded"' /test/cli-status.json >/dev/null
"$CLI" --server "$BASE_URL" --config /test/cli.yml --token "$OPERATOR_TOKEN" --output plain groups > /test/cli-groups.txt
grep -q -- 'comp.integration' /test/cli-groups.txt || __fail 'CLI group listing omitted the created group'
"$CLI" --server "$BASE_URL" --config /test/cli.yml --token "$OPERATOR_TOKEN" --json groups create comp.cli 'CLI managed group' > /test/cli-group-create.json
jq -e '.name == "comp.cli" and .description == "CLI managed group"' /test/cli-group-create.json >/dev/null || __fail 'CLI group creation returned unexpected group data'
"$CLI" --server "$BASE_URL" --config /test/cli.yml --token "$OPERATOR_TOKEN" --json groups update comp.cli visibility=private default_delivery_mode=announcement > /test/cli-group-update.json
jq -e '.visibility == "private" and .default_delivery_mode == "announcement"' /test/cli-group-update.json >/dev/null || __fail 'CLI group update omitted changed settings'
"$CLI" --server "$BASE_URL" --config /test/cli.yml --token "$OPERATOR_TOKEN" --json groups show comp.cli > /test/cli-group-show.json
jq -e '.name == "comp.cli" and .visibility == "private"' /test/cli-group-show.json >/dev/null || __fail 'CLI could not show a private group with an admin token'
"$CLI" --server "$BASE_URL" --config /test/cli.yml --token "$OPERATOR_TOKEN" --json groups delete comp.cli > /test/cli-group-delete.json
unset OPERATOR_TOKEN
"$CLI" --server "$BASE_URL" --config /test/cli.yml --token "$USER_API_TOKEN" --json tokens list > /test/cli-tokens.json
jq -e '.[] | select(.name == "integration-cli")' /test/cli-tokens.json >/dev/null || __fail 'authenticated CLI token listing omitted the created token'
"$CLI" --server "$BASE_URL" --config /test/cli.yml --token "$USER_API_TOKEN" --json tokens create cli-created read > /test/cli-token-create.json
CLI_TOKEN_ID="$(jq -er '.details.id' /test/cli-token-create.json)"
"$CLI" --server "$BASE_URL" --config /test/cli.yml --token "$USER_API_TOKEN" --json tokens revoke "$CLI_TOKEN_ID" > /test/cli-token-revoke.json
"$CLI" --server "$BASE_URL" --config /test/cli.yml --token "$USER_API_TOKEN" --json tokens list > /test/cli-tokens-after-revoke.json
jq -e 'any(.[]; .name == "integration-cli") and all(.[]; .name != "cli-created")' /test/cli-tokens-after-revoke.json >/dev/null || __fail 'CLI token revocation did not remove the created token'
unset CLI_TOKEN_ID
unset USER_API_TOKEN

printf '%s\n' 'Docker binary and HTTP integration checks passed'
CHECK_SCRIPT
chmod 700 "$TEST_DIR/check.sh"

docker network create --driver bridge "$NETWORK_NAME" >/dev/null
timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run --rm --no-healthcheck \
  --name "$CONTAINER_NAME" --network "$NETWORK_NAME" \
  --memory=512m --cpus=1 --stop-timeout=10 \
  --cpu-shares="${DOCKER_CPU_SHARES:-256}" \
  -e "TOR_WAIT=${TOR_WAIT:-300}" -e "I2P_WAIT=${I2P_WAIT:-600}" \
  -e "REQUIRE_OVERLAY=${REQUIRE_OVERLAY:-0}" \
  -v "$TEST_DIR:/test" alpine:latest /bin/sh -c 'apk add --no-cache curl bash file jq tor i2pd tzdata ca-certificates >/dev/null && exec bash /test/check.sh'
CONTAINER_NAME=""
docker network rm "$NETWORK_NAME" >/dev/null
NETWORK_NAME=""
printf '%s: Docker basic-tier checks passed\n' "$SCRIPT_NAME"
