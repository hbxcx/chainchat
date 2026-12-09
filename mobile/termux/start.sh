#!/data/data/com.termux/files/usr/bin/bash
# Daily launcher (same as the chainchat command, handy for plain bash in Termux)
cd "$HOME/chainchat" || { echo "Run setup.sh first"; exit 1; }
PORT="${PORT:-8088}"
exec python3 run.py --data-dir "${CHAINCHAT_DATA:-$HOME/chainchat-data}" \
  --ui-port "$PORT" --host 127.0.0.2 "$@"
