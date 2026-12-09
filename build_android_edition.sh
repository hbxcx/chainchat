#!/bin/sh
# Build both Android editions: Admin / Public
# Usage: ./build_android_edition.sh admin|public
# The public edition needs a mainnet description: dist/mainnet.json by default (then mainnet-test.json); override with MAINNET_SRC.
# The description is written to mainnet.json and mainnet_builtin.py in the source tree and compiled into the APK.
set -e
ROOT=$(cd "$(dirname "$0")" && pwd)
EDITION="${1:-admin}"
VERSION="${VERSION:-0.0.6}"
case "$EDITION" in
  admin)  NAME="ChainChat-Admin"  LABEL="Admin" ;;
  public) NAME="ChainChat-Public" LABEL="Public" ;;
  *) echo "Usage: $0 admin|public"; exit 1 ;;
esac
if [ "$EDITION" = "public" ]; then EDITION_ID="client"; else EDITION_ID="admin"; fi

ED_FILE="$ROOT/chainchat/edition.txt"
VER_FILE="$ROOT/chainchat/version.txt"
MN_FILE="$ROOT/chainchat/mainnet.json"
BUILTIN_FILE="$ROOT/chainchat/mainnet_builtin.py"
BACKUP_DIR="/tmp/chainchat_edition_backup_$$"
mkdir -p "$BACKUP_DIR"
[ -f "$ED_FILE" ] && cp "$ED_FILE" "$BACKUP_DIR/edition.txt" || true
[ -f "$VER_FILE" ] && cp "$VER_FILE" "$BACKUP_DIR/version.txt" || true
[ -f "$MN_FILE" ] && cp "$MN_FILE" "$BACKUP_DIR/mainnet.json" || true
[ -f "$BUILTIN_FILE" ] && cp "$BUILTIN_FILE" "$BACKUP_DIR/mainnet_builtin.py" || true
[ -f "$ROOT/chainchat/admin_api.py" ] && cp "$ROOT/chainchat/admin_api.py" "$BACKUP_DIR/admin_api.py" || true
[ -f "$ROOT/chainchat/web/admin.js" ] && cp "$ROOT/chainchat/web/admin.js" "$BACKUP_DIR/admin.js" || true
[ -f "$ROOT/chainchat/web/index.html" ] && cp "$ROOT/chainchat/web/index.html" "$BACKUP_DIR/index.html" || true
restore() {
  [ -f "$BACKUP_DIR/edition.txt" ] && cp "$BACKUP_DIR/edition.txt" "$ED_FILE" || rm -f "$ED_FILE"
  [ -f "$BACKUP_DIR/version.txt" ] && cp "$BACKUP_DIR/version.txt" "$VER_FILE" || rm -f "$VER_FILE"
  [ -f "$BACKUP_DIR/mainnet.json" ] && cp "$BACKUP_DIR/mainnet.json" "$MN_FILE" || rm -f "$MN_FILE"
  [ -f "$BACKUP_DIR/mainnet_builtin.py" ] && cp "$BACKUP_DIR/mainnet_builtin.py" "$BUILTIN_FILE" || rm -f "$BUILTIN_FILE"
  [ -f "$BACKUP_DIR/admin_api.py" ] && cp "$BACKUP_DIR/admin_api.py" "$ROOT/chainchat/admin_api.py" || rm -f "$ROOT/chainchat/admin_api.py"
  [ -f "$BACKUP_DIR/admin.js" ] && cp "$BACKUP_DIR/admin.js" "$ROOT/chainchat/web/admin.js" || rm -f "$ROOT/chainchat/web/admin.js"
  [ -f "$BACKUP_DIR/index.html" ] && cp "$BACKUP_DIR/index.html" "$ROOT/chainchat/web/index.html" || rm -f "$ROOT/chainchat/web/index.html"
  rm -rf "$BACKUP_DIR"
}
trap restore EXIT INT TERM

printf '%s\n' "$EDITION_ID" > "$ED_FILE"
printf '%s\n' "$VERSION" > "$VER_FILE"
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
  cp "$SRC" "$MN_FILE"
  python3 "$ROOT/tools/embed_mainnet.py" "$SRC" > "$BUILTIN_FILE"
  bash "$ROOT/tools/strip_admin_public.sh" "$ROOT/chainchat"
  # The public build must start from a clean output tree: Chaquopy's python
  # source/asset snapshots under android/app/build are reused by timestamp, so a
  # public build right after an admin build would carry admin_api.pyc and
  # web/admin.js into the public APK. Wipe the directory before gradle so the
  # sources are recollected from the just-stripped tree.
  echo "==> cleaning stale android/app/build (prevent admin assets leaking into the public APK)"
  rm -rf "$ROOT/android/app/build"
else
  rm -f "$MN_FILE"
  printf '%s\n' 'BUILTIN = {}' > "$BUILTIN_FILE"
  # The Copy task leaves the previous public build's mainnet description behind, so the admin edition must clear it
  rm -f "$ROOT/android/app/build/python-src/chainchat/mainnet.json"
fi

export JAVA_HOME=${JAVA_HOME:-$HOME/android-tools/jdk-17.0.21+9/Contents/Home}
export ANDROID_SDK_ROOT=${ANDROID_SDK_ROOT:-$HOME/android-tools/sdk}
GRADLE=${GRADLE:-$HOME/android-tools/gradle-8.2/bin/gradle}
printf 'sdk.dir=%s\n' "$ANDROID_SDK_ROOT" > "$ROOT/android/local.properties"

# The APK version must follow the backend version, or App info keeps showing the old version.
GRADLE_FILE="$ROOT/android/app/build.gradle"
VCODE=$(python3 -c 'import sys; v=sys.argv[1].split("."); print(int(v[0])*10000+int(v[1])*100+int(v[2]))' "$VERSION")
python3 - "$GRADLE_FILE" "$VERSION" "$VCODE" <<'EOF'
import re,sys
p,ver,code=sys.argv[1],sys.argv[2],sys.argv[3]
s=open(p).read()
s=re.sub(r'versionCode\s+\d+', 'versionCode '+code, s, count=1)
s=re.sub(r'versionName\s+"[^"]*"', 'versionName "'+ver+'"', s, count=1)
open(p,'w').write(s)
EOF
"$GRADLE" -p "$ROOT/android" --no-daemon assembleDebug

APK="$ROOT/android/app/build/outputs/apk/debug/app-debug.apk"
OUT="$ROOT/dist/ChainChat-${LABEL}-Android-${VERSION}.apk"

# AGP signing alone is not enough: with minSdk 24 AGP writes only v2/v3, no v1 (JAR) signature.
# Some vendor ROM installers read only the v1 certificate in META-INF and report that the package has no certificate.
# After zipalign, apksigner adds v1+v2+v3 explicitly, reusing the same keystore so updates install over the old app.
BT_DIR=$(ls -d "$ANDROID_SDK_ROOT/build-tools"/* 2>/dev/null | sort -V | tail -1)
if [ -z "$BT_DIR" ] || [ ! -x "$BT_DIR/apksigner" ]; then
  echo "!! apksigner not found ($ANDROID_SDK_ROOT/build-tools)"
  exit 3
fi
KS="${CC_KEYSTORE:-$HOME/.android/debug.keystore}"
KS_ALIAS="${CC_KEY_ALIAS:-androiddebugkey}"
KS_PASS="${CC_KEYSTORE_PASS:-android}"
KEY_PASS="${CC_KEY_PASS:-$KS_PASS}"
if [ ! -f "$KS" ]; then
  echo "!! keystore not found: $KS"
  exit 4
fi
ALIGNED=$(mktemp /tmp/cc-align.XXXXXX.apk)
"$BT_DIR/zipalign" -f -p 4 "$APK" "$ALIGNED"
"$BT_DIR/apksigner" sign --ks "$KS" --ks-pass "pass:$KS_PASS" --key-pass "pass:$KEY_PASS" \
  --ks-key-alias "$KS_ALIAS" --min-sdk-version 24 \
  --v1-signing-enabled true --v2-signing-enabled true --v3-signing-enabled true \
  --out "$OUT" "$ALIGNED"
rm -f "$ALIGNED"
"$BT_DIR/apksigner" verify -v --min-sdk-version 21 "$OUT" | head -5
echo "APK: $OUT"
ls -lh "$OUT"
