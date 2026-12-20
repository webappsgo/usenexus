#!/usr/bin/env bash

set -euo pipefail

project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$project_dir"

echo "Checking shipped dependency licenses..."
if ! command -v go-licenses >/dev/null 2>&1; then
  echo "ERROR: go-licenses not found; run inside casjaysdev/go:latest" >&2
  exit 69
fi

override_file="$project_dir/.github/license-overrides.txt"
ignore_args=()
override_rows=""
while read -r module license _note; do
  [[ -z "$module" || "$module" == \#* ]] && continue
  ignore_args+=(--ignore "$module")
  override_rows+="$module,$license"$'\n'
done <"$override_file"

echo "Scanning dependencies..."
licenses="$(go-licenses csv ./src/... "${ignore_args[@]}")"
licenses+=$'\n'"$override_rows"
if printf '%s\n' "$licenses" | grep -iE 'GPL|AGPL|LGPL'; then
  echo "ERROR: copyleft license detected" >&2
  echo "Remove the dependency or find an alternative." >&2
  exit 1
fi
if printf '%s\n' "$licenses" | grep -iE ',Unknown([,[:space:]]|$)'; then
  echo "ERROR: dependency license could not be established" >&2
  exit 1
fi

tmp_root="${TMPDIR:-$HOME/.local/tmp}"
run_root="$tmp_root/webappsgo/usenexus/runs"
mkdir -p "$run_root"
chmod 700 "$run_root"
license_dir="$(mktemp -d "$run_root/licenses-XXXXXX")"
trap 'rm -r -- "$license_dir"' EXIT

printf '%s\n' "$licenses" >"$license_dir/licenses.csv"

echo "All shipped dependency licenses are established and compatible."
echo "License report:"
cat "$license_dir/licenses.csv"
