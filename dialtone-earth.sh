#!/usr/bin/env sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
DIST_BIN="$ROOT/dist/dialtone-earth"

if [ -x "$DIST_BIN" ]; then
  exec "$DIST_BIN" "$@"
fi

cd "$ROOT/cli"
exec go run ./cmd/dialtone-earth "$@"
