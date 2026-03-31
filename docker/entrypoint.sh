#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────
# 0xrev Docker entrypoint
# Merges community YARA rules into the (possibly mounted) rules dir,
# then execs the requested command.
# ──────────────────────────────────────────────────────────
set -e

COMMUNITY_SRC="/opt/yara-community"
COMMUNITY_DST="/app/rules/yara/community"

# Ensure target dir exists (covers fresh host mounts)
mkdir -p "$COMMUNITY_DST"

# Copy community rules if not already present
if [ -d "$COMMUNITY_SRC" ] && [ "$(ls -A "$COMMUNITY_SRC" 2>/dev/null)" ]; then
    EXISTING=$(find "$COMMUNITY_DST" -name "*.yar" -o -name "*.yara" 2>/dev/null | wc -l)
    if [ "$EXISTING" -eq 0 ]; then
        cp "$COMMUNITY_SRC"/*.yar "$COMMUNITY_DST/" 2>/dev/null || true
        echo "[entrypoint] Copied $(ls "$COMMUNITY_DST"/*.yar 2>/dev/null | wc -l) community YARA rules"
    else
        echo "[entrypoint] Community YARA rules already present ($EXISTING rules)"
    fi
fi

# Execute the requested command
exec "$@"
