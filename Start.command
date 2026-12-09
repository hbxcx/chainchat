#!/bin/bash
# ChainChat one-click launcher (macOS / Linux)
cd "$(dirname "$0")" || exit 1
PORT=8088
echo "Starting ChainChat..."
python3 run.py --ui-port $PORT &
PID=$!
sleep 2
if command -v open >/dev/null 2>&1; then
  open "http://127.0.0.1:$PORT"
elif command -v xdg-open >/dev/null 2>&1; then
  xdg-open "http://127.0.0.1:$PORT"
fi
echo "UI: http://127.0.0.1:$PORT"
echo "Press Ctrl+C to stop the node."
wait $PID
