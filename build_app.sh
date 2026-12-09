#!/bin/bash
# Build ChainChat.app (macOS native window with an embedded Python backend)
set -e
ROOT="$(cd "$(dirname "$0")" && pwd)"
APP="$ROOT/dist/ChainChat.app"
RES="$APP/Contents/Resources"
WORK="/tmp/chainchat_build"
rm -rf "$APP" "$WORK"
mkdir -p "$APP/Contents/MacOS" "$RES/app" "$WORK"

echo "==> 1/7 copy backend code"
cp -R "$ROOT/chainchat" "$RES/app/chainchat"
cp "$ROOT/desktop_entry.py" "$RES/app/desktop_entry.py"
find "$RES/app" -name "__pycache__" -type d -prune -exec rm -rf {} + 2>/dev/null || true

echo "==> 2/7 generate icon"
swiftc -O -o "$WORK/makeicon" "$ROOT/desktop/makeicon.swift" -framework AppKit
"$WORK/makeicon" "$WORK/icon1024.png"
ICONSET="$WORK/ChainChat.iconset"
mkdir -p "$ICONSET"
for s in 16 32 128 256 512; do
  sips -z $s $s "$WORK/icon1024.png" --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
  d=$((s * 2))
  sips -z $d $d "$WORK/icon1024.png" --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$RES/ChainChat.icns"

echo "==> 3/7 build the native window shell (x86_64 + arm64 universal binary)"
swiftc -O -target x86_64-apple-macos12.0 -o "$WORK/shell_x86" \
  "$ROOT/desktop/main.swift" -framework AppKit -framework WebKit
swiftc -O -target arm64-apple-macos12.0 -o "$WORK/shell_arm" \
  "$ROOT/desktop/main.swift" -framework AppKit -framework WebKit
lipo -create -output "$APP/Contents/MacOS/ChainChat" "$WORK/shell_x86" "$WORK/shell_arm"
chmod +x "$APP/Contents/MacOS/ChainChat"
lipo -info "$APP/Contents/MacOS/ChainChat"

echo "==> 4/7 write Info.plist"
cat > "$APP/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>ChainChat</string>
  <key>CFBundleDisplayName</key><string>ChainChat</string>
  <key>CFBundleIdentifier</key><string>com.chainchat.desktop</string>
  <key>CFBundleExecutable</key><string>ChainChat</string>
  <key>CFBundleIconFile</key><string>ChainChat</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.7.7</string>
  <key>CFBundleVersion</key><string>15</string>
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
ditto -c -k --keepParent "$APP" "$ROOT/dist/ChainChat-macOS.zip"

echo "==> 7/7 build the dmg"
rm -f "$ROOT/dist/ChainChat-macOS.dmg"
hdiutil create -volname "ChainChat" -srcfolder "$APP" -ov -format UDZO \
  "$ROOT/dist/ChainChat-macOS.dmg" >/dev/null 2>&1 || echo "   dmg creation failed (zip only is fine)"

echo "done: $APP"
du -sh "$APP" "$ROOT/dist/ChainChat-macOS.zip" "$ROOT/dist/ChainChat-macOS.dmg" 2>/dev/null
