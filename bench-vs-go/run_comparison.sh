#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ ! -d "$SCRIPT_DIR/upstream-go" ]]; then
  echo "Cloning original github.com/1905/powjabbar into bench-vs-go/upstream-go..."
  git clone --depth 1 https://github.com/1905/powjabbar.git "$SCRIPT_DIR/upstream-go"
fi

echo ""
echo "=============================================================="
echo " 1/2: Running Original Go (github.com/1905/powjabbar)"
echo "=============================================================="
(cd "$SCRIPT_DIR" && go mod tidy && go test -bench=. -benchmem -benchtime=1s)

echo ""
echo "=============================================================="
echo " 2/2: Running Rust (pow-rs v2, --release)"
echo "=============================================================="
export PATH="$HOME/.cargo/bin:$PATH"
(cd "$ROOT_DIR" && cargo run --release -p pow-rs --example bench_compare)
