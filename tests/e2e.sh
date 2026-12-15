#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_NAME="${0##*/}"
PROJECT_ROOT="$(cd -- "${BASH_SOURCE[0]%/*}/.." && pwd)"
PROJECT_NAME="$(sed -n 's/^project_name:[[:space:]]*//p' "$PROJECT_ROOT/IDEA.md" | head -n 1 | tr -d '[:space:]')"
PROJECT_ORG="$(sed -n 's/^project_org:[[:space:]]*//p' "$PROJECT_ROOT/IDEA.md" | head -n 1 | tr -d '[:space:]')"
INTERNAL_NAME="$(sed -n 's/^internal_name:[[:space:]]*//p' "$PROJECT_ROOT/IDEA.md" | head -n 1 | tr -d '[:space:]')"
[[ -n "$PROJECT_NAME" && -n "$PROJECT_ORG" && -n "$INTERNAL_NAME" ]] || {
  printf '%s: project identity is missing from IDEA.md\n' "$SCRIPT_NAME" >&2
  exit 1
}

TMP_ROOT="${TMPDIR:-/tmp}/$PROJECT_ORG"
TEST_DIR=""
NETWORK_NAME=""
CHROME_NAME=""
TEST_NAME=""
CHROME_IP=""
GO_MOD_CACHE=""
GO_BUILD_CACHE=""
USENEXUS_E2E_TIMEOUT="${USENEXUS_E2E_TIMEOUT:-3600}"
USENEXUS_E2E_TEST_FILTER="${USENEXUS_E2E_TEST_FILTER:-.}"

__cleanup() {
  local status=$?
  trap - EXIT INT TERM
  if [[ -n "$TEST_NAME" ]]; then
    docker rm -f "$TEST_NAME" >/dev/null 2>&1 || true
  fi
  if [[ -n "$CHROME_NAME" ]]; then
    docker rm -f "$CHROME_NAME" >/dev/null 2>&1 || true
  fi
  if [[ -n "$NETWORK_NAME" ]]; then
    docker network rm "$NETWORK_NAME" >/dev/null 2>&1 || true
  fi
  if [[ -n "$TEST_DIR" && -d "$TEST_DIR" ]]; then
    if [[ "$status" -eq 0 ]]; then
      python3 -c 'import shutil,sys; shutil.rmtree(sys.argv[1])' "$TEST_DIR"
    else
      printf '%s: failure artifacts retained at %s/artifacts\n' "$SCRIPT_NAME" "$TEST_DIR" >&2
    fi
  fi
  exit "$status"
}

__fail() {
  printf '%s: %s\n' "$SCRIPT_NAME" "$1" >&2
  exit 1
}

trap __cleanup EXIT INT TERM

command -v docker >/dev/null 2>&1 || {
  printf '%s: Docker is required for the E2E suite\n' "$SCRIPT_NAME" >&2
  exit 69
}
[[ "$USENEXUS_E2E_TIMEOUT" =~ ^[1-9][0-9]*$ ]] || __fail "USENEXUS_E2E_TIMEOUT must be a positive number of seconds"
if [[ ! -f "$PROJECT_ROOT/tests/e2e/ssr_test.go" || ! -f "$PROJECT_ROOT/tests/e2e/ssr_page_test.go" || ! -f "$PROJECT_ROOT/tests/e2e/browser_test.go" ]]; then
  __fail "tagged E2E test suite is incomplete"
fi

mkdir -p "$TMP_ROOT"
TEST_DIR="$(mktemp -d "$TMP_ROOT/$INTERNAL_NAME-XXXXXX")"
chmod 700 "$TEST_DIR"
GO_MOD_CACHE="$TMP_ROOT/$INTERNAL_NAME/go/mod"
GO_BUILD_CACHE="$TMP_ROOT/$INTERNAL_NAME/go/build"
mkdir -p "$TEST_DIR/bin" "$TEST_DIR/artifacts" "$GO_MOD_CACHE" "$GO_BUILD_CACHE"
chmod 700 "$TEST_DIR/artifacts"

printf '%s: building server binary with the project Makefile\n' "$SCRIPT_NAME"
make -C "$PROJECT_ROOT" -o clean build PLATFORMS= \
  BINDIR="$TEST_DIR/bin" \
  RELDIR="$TEST_DIR/releases"
[[ -x "$TEST_DIR/bin/$PROJECT_NAME" ]] || __fail "server binary was not built"

BASE_VERSION="devel"
if [[ -r "$PROJECT_ROOT/release.txt" ]]; then
  RELEASE_VERSION="$(tr -d '[:space:]' <"$PROJECT_ROOT/release.txt")"
  [[ -z "$RELEASE_VERSION" ]] || BASE_VERSION="$RELEASE_VERSION"
fi
E2E_UPDATE_VERSION="${BASE_VERSION}-e2e-update"
mkdir -p "$TEST_DIR/bin-update"
printf '%s: building second server binary for worker update verification\n' "$SCRIPT_NAME"
make -C "$PROJECT_ROOT" -o clean build PLATFORMS= \
  VERSION="$E2E_UPDATE_VERSION" \
  BINDIR="$TEST_DIR/bin-update" \
  RELDIR="$TEST_DIR/releases-update"
[[ -x "$TEST_DIR/bin-update/$PROJECT_NAME" ]] || __fail "update server binary was not built"

SUFFIX="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
NETWORK_NAME="$PROJECT_NAME-e2e-net-$SUFFIX"
CHROME_NAME="$PROJECT_NAME-$SUFFIX"
TEST_NAME="$PROJECT_NAME-e2e-test-$(python3 -c 'import secrets; print(secrets.token_hex(4))')"

docker network create --driver bridge --internal "$NETWORK_NAME" >/dev/null
NETWORK_SUBNET="$(docker network inspect --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}' "$NETWORK_NAME")"
CHROME_IP="$(python3 -c 'import ipaddress,sys; print(next(value for index,value in enumerate(ipaddress.ip_network(sys.argv[1]).hosts()) if index == 1))' "$NETWORK_SUBNET")"
SERVER_IP="$(python3 -c 'import ipaddress,sys; print(next(value for index,value in enumerate(ipaddress.ip_network(sys.argv[1]).hosts()) if index == 2))' "$NETWORK_SUBNET")"
timeout -k 30 "$USENEXUS_E2E_TIMEOUT" docker run -d --rm --no-healthcheck --name "$CHROME_NAME" --network "$NETWORK_NAME" \
  --ip "$CHROME_IP" --add-host "usenexus.test:$SERVER_IP" \
  --memory=1g --cpus=2 --stop-timeout=10 \
  --entrypoint /bin/bash chromedp/headless-shell:latest \
  -c "socat TCP4-LISTEN:64000,fork,bind=127.0.0.1 TCP4:$SERVER_IP:64000 & exec /headless-shell/run.sh --user-data-dir=/tmp/chrome-profile" >/dev/null

printf '%s: running SSR, no-JavaScript, and full-browser suites\n' "$SCRIPT_NAME"
timeout -k 30 "$USENEXUS_E2E_TIMEOUT" docker run --rm --no-healthcheck --name "$TEST_NAME" --network "$NETWORK_NAME" \
  --ip "$SERVER_IP" --add-host "usenexus.test:$SERVER_IP" \
  --memory=2g --cpus=2 --stop-timeout=10 \
  -v "$PROJECT_ROOT:/app:ro" -v "$TEST_DIR:/test" \
  -w /app -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
  -e DOMAIN=usenexus.test \
  -e E2E_SERVER_BIN="/test/bin/$PROJECT_NAME" \
  -e E2E_UPDATE_SERVER_BIN="/test/bin-update/$PROJECT_NAME" \
  -e E2E_SERVER_HOST=auto \
  -e E2E_SERVER_PORT=64000 \
  -e E2E_CHROME_WS="ws://$CHROME_IP:9222" \
  -e E2E_ARTIFACT_DIR=/test/artifacts \
  -v "$GO_MOD_CACHE:/usr/local/share/go/pkg/mod" \
  -v "$GO_BUILD_CACHE:/usr/local/share/go/cache" \
  -e E2E_TEST_FILTER="$USENEXUS_E2E_TEST_FILTER" \
  casjaysdev/go:latest sh -c "set -eu; go test -timeout=45m -tags e2e -run \"\$E2E_TEST_FILTER\" -count=1 -v ./tests/e2e/..."

docker rm -f "$CHROME_NAME" >/dev/null
CHROME_NAME=""
docker network rm "$NETWORK_NAME" >/dev/null
NETWORK_NAME=""
printf '%s: browser E2E checks passed\n' "$SCRIPT_NAME"
