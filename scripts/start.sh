#!/usr/bin/env bash
# Start NetShield on the specified interface.
set -euo pipefail

INTERFACE="${NETSHIELD_INTERFACE:-eth0}"
CONFIG="${NETSHIELD_CONFIG:-config/netshield.yaml}"
DRY_RUN="${NETSHIELD_DRY_RUN:-}"

EXTRA_FLAGS=""
if [[ -n "$DRY_RUN" ]]; then
    EXTRA_FLAGS="--dry-run"
fi

# Activate virtual environment if present
if [[ -f ".venv/bin/activate" ]]; then
    # shellcheck disable=SC1091
    source .venv/bin/activate
fi

echo "[NetShield] Starting on interface=$INTERFACE config=$CONFIG"
exec python main.py $EXTRA_FLAGS --config "$CONFIG" start --interface "$INTERFACE"
