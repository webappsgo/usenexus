#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! command -v docker >/dev/null 2>&1; then
  printf '%s\n' 'ERROR: docker not found: every test script builds with Docker' >&2
  printf '%s\n' 'Install Docker: https://docker.com/' >&2
  exit 69
fi

printf '%s\n' 'Docker detected - running the basic tests...'
exec "$SCRIPT_DIR/docker.sh"
