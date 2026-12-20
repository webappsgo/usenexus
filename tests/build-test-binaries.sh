#!/usr/bin/env bash
set -Eeuo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PROJECT_NAME="$(sed -n 's/^project_name:[[:space:]]*//p' "$PROJECT_ROOT/IDEA.md" | head -n 1 | tr -d '[:space:]')"
[[ -n "$PROJECT_NAME" ]] || {
  printf 'build-test-binaries.sh: project name is missing from IDEA.md\n' >&2
  exit 1
}

if [[ $# -ne 4 ]]; then
  printf 'Usage: %s <binary-directory> <project-temp-directory> <go-module-cache> <go-build-cache>\n' "$0" >&2
  exit 2
fi

BIN_DIR="$1"
PROJECT_TMP_DIR="$2"
GO_CACHE="$3"
GO_BUILD="$4"
mkdir -p "$BIN_DIR" "$GO_CACHE" "$GO_BUILD" "$PROJECT_TMP_DIR/runs"

make -C "$PROJECT_ROOT" build \
  PROJECT_TMP_DIR="$PROJECT_TMP_DIR" \
  BINDIR="$BIN_DIR" \
  GO_CACHE="$GO_CACHE" \
  GO_BUILD="$GO_BUILD" \
  PLATFORMS=
