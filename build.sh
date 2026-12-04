#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ -n "${PYTHON:-}" ]; then
    exec "$PYTHON" "$ROOT/src/build.py" "$@"
elif command -v python3 >/dev/null 2>&1; then
    exec python3 "$ROOT/src/build.py" "$@"
else
    exec python "$ROOT/src/build.py" "$@"
fi
