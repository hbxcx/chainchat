#!/bin/bash
# Build the Windows portable edition (Electron window + embedded CPython + the same backend)
set -e
ROOT="$(cd "$(dirname "$0")" && pwd)"
WIN="$ROOT/build/win"
PKG="$WIN/ChainChat-win32-x64"
DIST="$ROOT/dist"

echo "==> 1/6 check the Electron build dependencies"
if [ ! -x "$ROOT/desktop/win/node_modules/.bin/electron" ]; then
  (cd "$ROOT/desktop/win" && ELECTRON_MIRROR="https://npmmirror.com/mirrors/electron/" npm install --no-audit --no-fund)
fi

echo "==> 2/6 prepare the backend and bundled Python"
rm -rf "$WIN"
mkdir -p "$WIN"
(cd "$ROOT/desktop/win" && node package.js)
mkdir -p "$PKG/resources/backend" "$PKG/resources/python"
cp -R "$ROOT/chainchat" "$PKG/resources/backend/chainchat"
cp "$ROOT/desktop_entry.py" "$PKG/resources/backend/desktop_entry.py"
find "$PKG/resources/backend" -name "__pycache__" -type d -prune -exec rm -rf {} + 2>/dev/null || true
if [ ! -f "$WIN/python-embed.zip" ]; then
  if [ -f "$ROOT/build/python-embed.zip" ]; then
    cp "$ROOT/build/python-embed.zip" "$WIN/python-embed.zip"
  else
    curl -fL --retry 5 --max-time 180 -o "$WIN/python-embed.zip" \
      "https://www.python.org/ftp/python/3.9.13/python-3.9.13-embed-amd64.zip"
    cp "$WIN/python-embed.zip" "$ROOT/build/python-embed.zip"
  fi
fi
unzip -q "$WIN/python-embed.zip" -d "$PKG/resources/python"
# Let the embedded interpreter find chainchat and desktop_entry.py under ../backend
printf 'python39.zip\n.\n../backend\n' > "$PKG/resources/python/python39._pth"

echo "==> 3/6 write the usage notes"
cat > "$PKG/README-Windows.txt" <<'TXT'
ChainChat · Windows portable edition

1. Extract the whole folder anywhere (do not copy only the exe).
2. Double-click ChainChat.exe; the window is the chat UI, no browser opens.
3. Data lives in %APPDATA%\ChainChat\data; delete that directory to uninstall/wipe.
4. If Windows Firewall prompts, allow "Private networks", or phones on the same Wi-Fi cannot reach it.
5. After registering, use "Save certificate" to store the .ccert; servers keep no copy, so a lost file cannot be recovered.
6. Phone access on the same Wi-Fi: see the address under Help -> Phone/tablet access...
7. This build is not code-signed, so SmartScreen may warn about an unknown publisher; click "More info -> Run anyway".
TXT

echo "==> 4/6 build the zip"
rm -f "$DIST/ChainChat-Windows-x64.zip"
(cd "$WIN" && zip -qr "$DIST/ChainChat-Windows-x64.zip" "ChainChat-win32-x64")

echo "==> 5/6 result"
du -sh "$PKG" "$DIST/ChainChat-Windows-x64.zip"
echo "Windows package: $DIST/ChainChat-Windows-x64.zip"
