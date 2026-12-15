#!/usr/bin/env bash
# Run through test/run-netns.sh so even the underlay bridge is private.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
if [ "${CRYONET_NETNS_WRAPPED:-0}" != 1 ]; then
    exec "$here/run-netns.sh" "$0" "$@"
fi
export OUT=${OUT:-$here/results/babel-$(date +%Y%m%d-%H%M%S)}
mkdir -p "$OUT"
exec > >(tee "$OUT/run.log") 2>&1
if [ "${1:-}" != --reboots-only ]; then
    OUT="$OUT/preflight" "$here/rfc9229_prereq_netns.sh"
fi
exec python3 -B -u "$here/babel_cost.py" "$@"
