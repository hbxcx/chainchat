#!/bin/bash
# Build both macOS editions: Admin / Public
# Usage: ./build_macos_edition.sh admin|public
# The public edition needs a mainnet description: dist/mainnet.json by default (then mainnet-test.json); override with MAINNET_SRC.
# The description is written to the shipped mainnet.json and mainnet_builtin.py, with a built-in fallback inside the app.
set -e
ROOT="$(cd "$(dirname "$0")" && pwd)"
EDITION="${1:-admin}"
VERSION="${VERSION:-0.0.6}"
case "$EDITION" in
  admin)  NAME="ChainChat-Admin";  LABEL="Admin"; TAG="Admin";  BUNDLE="com.chainchat.admin"; EDITION_ID="admin"; DISPLAY="ChainChat Admin" ;;
  public) NAME="ChainChat-Public"; LABEL="Public";   TAG="Public"; BUNDLE="com.chainchat.public"; EDITION_ID="client"; DISPLAY="ChainChat Public" ;;
  *) echo "Usage: $0 admin|public"; exit 1 ;;
esac
# APP_DIR is only the parent of the .app; the bundle is always $NAME.app so the directory ends with .app and
# ditto --keepParent and hdiutil srcfolder both produce a valid top-level .app.
if [ -n "${APP_DIR:-}" ]; then
  APP="$APP_DIR/$NAME.app"
else
  APP="$ROOT/dist/$NAME.app"
fi
RES="$APP/Contents/Resources"
WORK="/tmp/chainchat_build_$EDITION"
rm -rf "$APP" "$WORK"
mkdir -p "$APP/Contents/MacOS" "$RES/app" "$WORK"

echo "==> 1/7 copy backend code ($LABEL)"
cp -R "$ROOT/chainchat" "$RES/app/chainchat"
cp "$ROOT/desktop_entry.py" "$RES/app/desktop_entry.py"
find "$RES/app" -name "__pycache__" -type d -prune -exec rm -rf {} + 2>/dev/null || true
printf '%s\n' "$EDITION_ID" > "$RES/app/chainchat/edition.txt"
printf '%s\n' "$VERSION" > "$RES/app/chainchat/version.txt"
if [ "$EDITION" = "public" ]; then
  SRC="${MAINNET_SRC:-}"
  if [ -z "$SRC" ]; then
    for c in "$ROOT/dist/mainnet.json" "$ROOT/mainnet.json" "$ROOT/dist/mainnet-test.json"; do
      [ -f "$c" ] && SRC="$c" && break
    done
  fi
  if [ ! -f "$SRC" ]; then
    echo "!! public edition is missing a mainnet description: $SRC"
    echo "   initialise with the admin edition, save the mainnet description, then rebuild with MAINNET_SRC=..."
    exit 2
  fi
  cp "$SRC" "$RES/app/chainchat/mainnet.json"
  python3 "$ROOT/tools/embed_mainnet.py" "$SRC" > "$RES/app/chainchat/mainnet_builtin.py"
  echo "   mainnet description shipped and compiled in: $SRC"
else
  rm -f "$RES/app/chainchat/mainnet.json"
  printf '%s\n' 'BUILTIN = {}' > "$RES/app/chainchat/mainnet_builtin.py"
fi

echo "==> 1b/7 pack backend sources into the pak (in-memory import, no plaintext .py)"
if [ "$EDITION" = "public" ]; then
  bash "$ROOT/tools/strip_admin_public.sh" "$RES/app/chainchat"
fi
python3 "$ROOT/tools/pack_backend.py" "$RES/app/chainchat" "$RES/app/chainchat.pak"
find "$RES/app/chainchat" -name "*.py" -type f -delete
cp "$ROOT/_pak_loader.py" "$RES/app/_pak_loader.py"

echo "==> 2/7 generate icon"
swiftc -O -o "$WORK/makeicon" "$ROOT/desktop/makeicon.swift" -framework AppKit
"$WORK/makeicon" "$WORK/icon1024.png"
ICONSET="$WORK/$NAME.iconset"
mkdir -p "$ICONSET"
for s in 16 32 128 256 512; do
  sips -z $s $s "$WORK/icon1024.png" --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
  d=$((s * 2))
  sips -z $d $d "$WORK/icon1024.png" --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$RES/ChainChat.icns"

echo "==> 3/7 build the native window shell (x86_64 + arm64)"
swiftc -O -target x86_64-apple-macos12.0 -o "$WORK/shell_x86" \
  "$ROOT/desktop/main.swift" -framework AppKit -framework WebKit
swiftc -O -target arm64-apple-macos12.0 -o "$WORK/shell_arm" \
  "$ROOT/desktop/main.swift" -framework AppKit -framework WebKit
lipo -create -output "$APP/Contents/MacOS/ChainChat" "$WORK/shell_x86" "$WORK/shell_arm"
chmod +x "$APP/Contents/MacOS/ChainChat"
lipo -info "$APP/Contents/MacOS/ChainChat"

echo "==> 4/7 write Info.plist"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>$NAME</string>
  <key>CFBundleDisplayName</key><string>$DISPLAY</string>
  <key>CFBundleIdentifier</key><string>$BUNDLE</string>
  <key>CFBundleExecutable</key><string>ChainChat</string>
  <key>CFBundleIconFile</key><string>ChainChat</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>20</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSHumanReadableCopyright</key><string>ChainChat · local node + end-to-end encrypted chat</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.social-networking</string>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsLocalNetworking</key><true/>
    <key>NSAllowsArbitraryLoads</key><false/>
  </dict>
</dict>
</plist>
PLIST

echo "==> 5/7 sign"
SIGN_ID="${SIGN_ID:--}"
if [ "$SIGN_ID" = "-" ]; then
  codesign --force --deep --sign - "$APP" >/dev/null 2>&1 \
    && echo "   ad-hoc signing done (not notarised; right-click to open when distributing)" \
    || echo "   signing skipped (local runs are unaffected)"
else
  codesign --force --deep --options runtime --timestamp --sign "$SIGN_ID" "$APP" \
    && echo "   Developer ID signing done: $SIGN_ID"
fi
codesign --verify --deep --strict --verbose=2 "$APP" 2>&1 | tail -2

echo "==> 6/7 build the zip"
# Delivery: .app + clean-up script (double-click deletes the local data too)
STAGE="/tmp/ccstage-$TAG"
rm -rf "$STAGE" && mkdir -p "$STAGE"
cp -R "$APP" "$STAGE/$NAME.app"
cp "$ROOT/desktop/Clean-ChainChat-Data.command" "$STAGE/Clean-ChainChat-Data.command"
chmod +x "$STAGE/Clean-ChainChat-Data.command"
ln -s /Applications "$STAGE/Applications"
ditto -c -k "$STAGE" "$ROOT/dist/ChainChat-${TAG}-macOS-${VERSION}.zip"

echo "==> 7/7 build the dmg"
rm -f "$ROOT/dist/ChainChat-${TAG}-macOS-${VERSION}.dmg"
hdiutil create -volname "ChainChat ${TAG}" -srcfolder "$STAGE" -ov -format UDZO \
  "$ROOT/dist/ChainChat-${TAG}-macOS-${VERSION}.dmg" >/dev/null 2>&1 \
  || echo "   dmg creation failed (zip only is fine)"

echo "done: $APP"
du -sh "$APP" "$ROOT/dist/ChainChat-${TAG}-macOS-${VERSION}.zip" 2>/dev/null
