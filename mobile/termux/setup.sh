#!/data/data/com.termux/files/usr/bin/bash
# ChainChat Termux deployment script (a phone running as a standalone node)
# Usage:
#   1) Install Termux (F-Droid build) and run termux-setup-storage to allow file access
#   2) Copy the whole project folder to Download/chainchat on the phone
#   3) In Termux run: bash ~/storage/downloads/chainchat/mobile/termux/setup.sh
set -e

SRC="${1:-$HOME/storage/downloads/chainchat}"
DEST="${CHAINCHAT_DIR:-$HOME/chainchat}"

if [ ! -f "$SRC/run.py" ]; then
  echo "x project not found: $SRC/run.py"
  echo "  put the project in Download/chainchat, or run: bash setup.sh /path/to/chainchat"
  exit 1
fi

echo "==> 1/4 install Python (about 1-2 minutes the first time)"
pkg update -y >/dev/null 2>&1 || true
pkg install -y python >/dev/null

echo "==> 2/4 copy the code to $DEST"
mkdir -p "$DEST"
cp -R "$SRC"/. "$DEST"/

echo "==> 3/4 write the chainchat launcher"
mkdir -p "$PREFIX/bin"
cat > "$PREFIX/bin/chainchat" <<'EOF'
#!/data/data/com.termux/files/usr/bin/bash
cd "$HOME/chainchat" || { echo "missing ~/chainchat"; exit 1; }
PORT="${PORT:-8088}"
DATA="${CHAINCHAT_DATA:-$HOME/chainchat-data}"
echo "ChainChat node starting... UI http://127.0.0.2:$PORT/"
echo "(to connect to other LAN nodes, add --peer <peer IP>:39600 to the command below)"
exec python3 run.py --data-dir "$DATA" --ui-port "$PORT" --host 127.0.0.2 "$@"
EOF
chmod +x "$PREFIX/bin/chainchat"

echo "==> 4/4 self-check"
python3 - <<'PY'
import sys
sys.path.insert(0, __import__('os').path.expanduser('~/chainchat'))
from chainchat import crypto
print("   Python", sys.version.split()[0], "· crypto module OK")
PY

echo
echo "v deployment complete. Start it like this from now on:"
echo "    chainchat"
echo "  then open http://127.0.0.2:8088/ in the phone browser"
echo "  to join a node on a Mac: chainchat --peer 192.168.x.x:39600"
