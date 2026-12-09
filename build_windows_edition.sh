#!/bin/bash
# Build both Windows editions: Admin / Public
# Usage: ./build_windows_edition.sh admin|public
# The public edition needs a mainnet description: dist/mainnet.json by default (then mainnet-test.json); override with MAINNET_SRC.
# The description is written to the shipped mainnet.json and mainnet_builtin.py, with a built-in fallback inside the app.
set -e
ROOT="$(cd "$(dirname "$0")" && pwd)"
EDITION="${1:-admin}"
VERSION="${VERSION:-0.0.6}"
case "$EDITION" in
  admin)  NAME="ChainChat-Admin";  LABEL="Admin" ;;
  public) NAME="ChainChat-Public"; LABEL="Public" ;;
  *) echo "Usage: $0 admin|public"; exit 1 ;;
esac
if [ "$EDITION" = "public" ]; then EDITION_ID="client"; DATA_DIR_NAME="ChainChat-Public"; else EDITION_ID="admin"; DATA_DIR_NAME="ChainChat"; fi
OUT="$ROOT/build/win-$EDITION"
PKG="$OUT/$NAME-win32-x64"
DIST="$ROOT/dist"

echo "==> 1/6 check the Electron build dependencies"
if [ ! -x "$ROOT/desktop/win/node_modules/.bin/electron" ]; then
  (cd "$ROOT/desktop/win" && ELECTRON_MIRROR="https://npmmirror.com/mirrors/electron/" npm install --no-audit --no-fund)
fi

echo "==> 2/6 package the Electron shell"
rm -rf "$OUT"
mkdir -p "$OUT"
(cd "$ROOT/desktop/win" && CC_PACKAGE_NAME="$NAME" CC_PACKAGE_OUT="$OUT" CC_APP_VERSION="$VERSION" node package.js)

echo "==> 3/6 copy the backend and the bundled Python"
mkdir -p "$PKG/resources/backend" "$PKG/resources/python"
cp -R "$ROOT/chainchat" "$PKG/resources/backend/chainchat"
cp "$ROOT/desktop_entry.py" "$PKG/resources/backend/desktop_entry.py"
find "$PKG/resources/backend" -name "__pycache__" -type d -prune -exec rm -rf {} + 2>/dev/null || true
printf '%s\n' "$EDITION_ID" > "$PKG/resources/backend/chainchat/edition.txt"
printf '%s\n' "$VERSION" > "$PKG/resources/backend/chainchat/version.txt"
if [ "$EDITION" = "public" ]; then
  SRC="${MAINNET_SRC:-}"
  if [ -z "$SRC" ]; then
    for c in "$ROOT/dist/mainnet.json" "$ROOT/mainnet.json" "$ROOT/dist/mainnet-test.json"; do
      [ -f "$c" ] && SRC="$c" && break
    done
  fi
  if [ ! -f "$SRC" ]; then
    echo "!! public edition is missing a mainnet description: $SRC"
    exit 2
  fi
  cp "$SRC" "$PKG/resources/backend/chainchat/mainnet.json"
  python3 "$ROOT/tools/embed_mainnet.py" "$SRC" > "$PKG/resources/backend/chainchat/mainnet_builtin.py"
  echo "   mainnet description shipped and compiled in: $SRC"
else
  rm -f "$PKG/resources/backend/chainchat/mainnet.json"
  printf '%s\n' 'BUILTIN = {}' > "$PKG/resources/backend/chainchat/mainnet_builtin.py"
fi
echo "==> 3b/6 pack backend sources into the pak (in-memory import, no plaintext .py)"
if [ "$EDITION" = "public" ]; then
  bash "$ROOT/tools/strip_admin_public.sh" "$PKG/resources/backend/chainchat"
fi
python3 "$ROOT/tools/pack_backend.py" "$PKG/resources/backend/chainchat" "$PKG/resources/backend/chainchat.pak"
find "$PKG/resources/backend/chainchat" -name "*.py" -type f -delete
cp "$ROOT/_pak_loader.py" "$PKG/resources/backend/_pak_loader.py"
if [ ! -f "$ROOT/build/python-embed.zip" ]; then
  curl -fL --retry 5 --max-time 180 -o "$ROOT/build/python-embed.zip" \
    "https://www.python.org/ftp/python/3.9.13/python-3.9.13-embed-amd64.zip"
fi
unzip -q "$ROOT/build/python-embed.zip" -d "$PKG/resources/python"
printf 'python39.zip\n.\n../backend\n' > "$PKG/resources/python/python39._pth"

echo "==> 4/6 write the usage notes"
cat > "$PKG/README-Windows.txt" <<TXT
ChainChat · Windows portable edition ($LABEL / $VERSION)

1. Extract the whole folder anywhere (do not copy only the exe).
2. Double-click ChainChat.exe; the window is the chat UI, no browser opens.
3. Data lives in %APPDATA%\\$DATA_DIR_NAME\\data; delete that directory to uninstall/wipe.
4. If Windows Firewall prompts on first start, allow "Private networks".
5. After registering, use "Save certificate" to store the .ccert; servers keep no copy, so a lost file cannot be recovered.
6. The top menu bar is removed in this build; everything happens inside the window.
7. This build is not code-signed, so SmartScreen may warn about an unknown publisher; click "More info -> Run anyway".
TXT

echo "==> 5/6 keep only the single-file installer"
# Windows delivers one exe only; the portable directory feeds the installer and is no longer zipped.
echo "Portable build ready: $OUT"

echo "==> 6/6 result"
du -sh "$PKG"
