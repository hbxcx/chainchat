#!/bin/bash
# ChainChat uninstall cleanup (macOS / Linux): same as python3 tools/wipe_data.py
# Usage: ./uninstall_clean.sh [--dry-run]
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
exec python3 "$HERE/wipe_data.py" "$@"
