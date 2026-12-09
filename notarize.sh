#!/bin/bash
# ChainChat notarisation script
# Prerequisite: signed with a Developer ID certificate (SIGN_ID=... ./build_app.sh) and notary credentials stored.
# Usage: ./notarize.sh [dist/ChainChat-macOS.dmg]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
TARGET="${1:-$ROOT/dist/ChainChat-macOS.dmg}"
PROFILE="${NOTARY_PROFILE:-chainchat-notary}"

[ -f "$TARGET" ] || { echo "x not found: $TARGET"; exit 1; }

echo "==> check the signature"
codesign --verify --deep --strict --verbose=2 "$ROOT/dist/ChainChat.app" 2>&1 | tail -2
if ! codesign -dv "$ROOT/dist/ChainChat.app" 2>&1 | grep -q "Authority=Developer ID Application"; then
  echo "x ad-hoc signature; notarisation will be refused. Run: SIGN_ID=\"Developer ID Application: ...\" ./build_app.sh"
  exit 1
fi

echo "==> submit for notarisation (profile: $PROFILE, usually 1-5 minutes)"
if ! xcrun notarytool submit "$TARGET" --keychain-profile "$PROFILE" --wait; then
  echo
  echo "x submission failed. Common causes: credentials not stored (xcrun notarytool store-credentials $PROFILE ...),"
  echo "  the certificate is not Developer ID Application, or unsigned executables remain in the bundle."
  exit 1
fi

echo "==> staple the ticket to the dmg"
xcrun stapler staple "$TARGET" || echo "  stapling failed (online verification still works)"
xcrun stapler validate "$TARGET" 2>&1 | tail -2 || true

echo "==> Gatekeeper verification"
spctl -a -vv -t open --context context:primary-signature "$TARGET" 2>&1 || true
echo "done: $TARGET"
