#!/bin/sh
# Use a trusted runner step outside both read-only trees. Run for every change.
set -eu
: "${BASE_TREE:?prepared base directory required}"
: "${HEAD_TREE:?prepared PR head directory required}"
: "${PR_HEAD:?owner/repository@full-commit required}"
: "${SCOUT_BIN:?absolute trusted executable required}"
: "${SCOUT_CONFIG:?absolute operator config required}"
case "$SCOUT_BIN" in /*) ;; *) exit 2 ;; esac
case "$SCOUT_CONFIG" in /*) ;; *) exit 2 ;; esac
set -- compare -R --config "$SCOUT_CONFIG" --files all --format markdown \
  --pr-provider "${PR_PLATFORM:-github}" --pr-head "$PR_HEAD"
if [ -n "${SCOUT_PROJECT_ID:-}" ]; then set -- "$@" --project-id "$SCOUT_PROJECT_ID"; fi
if [ -n "${SCOUT_PACK_STORE:-}" ]; then
  set -- "$@" --pack-store "$SCOUT_PACK_STORE" --pack-key "${SCOUT_PACK_KEY:?}" \
    --pack-publisher "${SCOUT_PACK_PUBLISHER:?}" --pack-sha256 "${SCOUT_PACK_SHA256:?}"
fi
exec "$SCOUT_BIN" "$@" -- "$BASE_TREE" "$HEAD_TREE"
