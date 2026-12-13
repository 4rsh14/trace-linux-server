#!/usr/bin/env bash
# Build (if needed) and install trace as a `trace` command plus a
# systemd unit — thin wrapper over `trace-linux-server install`.
#
#   ./packaging/install.sh                    # user install (~/.local)
#   ./packaging/install.sh --system           # system install (/usr/local, sudo)
#   ./packaging/install.sh --addr 0.0.0.0:8787
set -euo pipefail
cd "$(dirname "$0")/.."

BIN=target/release/trace-linux-server

if [[ ! -x "$BIN" ]]; then
  echo "Building trace-linux-server (release)…"
  cargo build --release
fi

exec "$BIN" install "$@"
