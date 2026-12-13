#!/usr/bin/env bash
# Build (if needed) and run trace-linux-server.
#
#   ./scripts/run.sh                 # web + TUI (TUI only on a TTY)
#   ./scripts/run.sh --web-only      # headless: web dashboard only
#   ./scripts/run.sh --addr 0.0.0.0:8787 --web-only
#   ./scripts/run.sh --root          # sudo (DNS sniff, nft diff, all sockets)
#   ./scripts/run.sh --snapshot      # one-shot JSON snapshot (2.5 s), exit
set -euo pipefail
cd "$(dirname "$0")/.."

BIN=target/release/trace-linux-server

if [[ ! -x "$BIN" ]]; then
  echo "Building trace-linux-server (release)…"
  cargo build --release
fi

# Optional tools the collectors shell out to; everything degrades
# gracefully without them, but warn so "Firewall offline" is explained.
missing=()
for t in nft ss; do
  command -v "$t" >/dev/null 2>&1 || missing+=("$t")
done
if (( ${#missing[@]} )); then
  echo "warning: missing optional tools: ${missing[*]}" >&2
  echo "  nft — firewall diffing unavailable; ss — per-pid transfer counters unavailable" >&2
fi

# --root passthrough (no DISPLAY/Wayland env needed: headless by design)
if [[ "${1:-}" == "--root" ]]; then
  shift
  exec sudo "$BIN" "$@"
fi

exec "$BIN" "$@"
