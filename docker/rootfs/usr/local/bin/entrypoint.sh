#!/bin/bash
set -euo pipefail

if [ "$#" -gt 0 ]; then
  exec "$@"
fi
exec /usr/local/bin/usenexus
