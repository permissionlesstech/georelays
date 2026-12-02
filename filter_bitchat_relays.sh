#!/bin/bash
set -euo pipefail

# Filter Nostr relays for BitChat compatibility (kind 20000 read and write).
# Preserves the legacy stdin/stdout interface and CONCURRENCY / NOSTR_SECRET_KEY
# environment variables while delegating to the high-concurrency async Python
# verifier (filter_bitchat_relays.py).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -n "${PYTHON:-}" ]]; then
    PYTHON_BIN="$PYTHON"
elif [[ -x "$SCRIPT_DIR/.venv/bin/python" ]]; then
    PYTHON_BIN="$SCRIPT_DIR/.venv/bin/python"
else
    PYTHON_BIN="python3"
fi

exec "$PYTHON_BIN" "$SCRIPT_DIR/filter_bitchat_relays.py" "$@"
