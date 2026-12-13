#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
chmod +x "$SCRIPT_DIR/hfsync.py" "$SCRIPT_DIR/main.py"
ln -sf "$SCRIPT_DIR/hfsync.py" /usr/local/bin/hfsync

echo "Installed global CLI: /usr/local/bin/hfsync -> $SCRIPT_DIR/hfsync.py"
echo "Run 'hfsync --help' to get started."
