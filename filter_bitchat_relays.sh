#!/bin/bash
set -e

# Use the caller's signer or generate one ephemeral identity for the filter run.
if [[ -z "${NOSTR_SECRET_KEY:-}" ]]; then
    if ! NOSTR_SECRET_KEY=$(nak key generate); then
        echo "Failed to generate an ephemeral Nostr signing key" >&2
        exit 1
    fi
fi
export NOSTR_SECRET_KEY

exec python3 "$(dirname -- "${BASH_SOURCE[0]}")/filter_bitchat_relays.py" "$@"
