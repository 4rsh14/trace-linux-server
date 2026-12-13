#!/usr/bin/env bash
# Build (if needed) and remove the installed `trace` launcher +
# systemd unit — thin wrapper over `trace-linux-server uninstall`.
#
#   ./packaging/uninstall.sh            # user install (~/.local)
#   ./packaging/uninstall.sh --system   # system install (/usr/local, sudo)
set -euo pipefail
cd "$(dirname "$0")/.."

BIN=target/release/trace-linux-server

if [[ ! -x "$BIN" ]]; then
  echo "Building trace-linux-server (release)…"
  cargo build --release
fi

exec "$BIN" uninstall "$@"
