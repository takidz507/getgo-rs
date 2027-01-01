#!/usr/bin/env bash
# تشغيل محلي للتجربة: http://127.0.0.1:8787
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
export HOST="${HOST:-127.0.0.1}" PORT="${PORT:-8787}"
export GETGO_DOWNLOADS="${GETGO_DOWNLOADS:-$PWD/downloads}"
cargo run --release -p getgo-web
