#!/bin/bash
# Package build/win-<edition>/...-win32-x64 into a single-file Windows installer (.exe).
# Usage: bash tools/build_windows_exe.sh admin|public
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
EDITION="${1:-admin}"
VERSION="${VERSION:-0.0.6}"
case "$EDITION" in
  admin)  NAME="ChainChat-Admin";  TAG="Admin"; APP_NAME="ChainChat Admin";  UNINST="ChainChatAdmin" ;;
  public) NAME="ChainChat-Public"; TAG="Public"; APP_NAME="ChainChat";        UNINST="ChainChatPublic" ;;
  *) echo "Usage: $0 admin|public"; exit 1 ;;
esac
SRC="$ROOT/build/win-$EDITION/$NAME-win32-x64"
OUT="$ROOT/dist/ChainChat-${TAG}-Windows-x64-${VERSION}.exe"
ICON="$ROOT/desktop/win/assets/icon.ico"
NSIS="${NSIS:-$HOME/Library/Caches/electron-builder/nsis/nsis-3.0.4.1/mac/makensis}"
[ -x "$NSIS" ] || NSIS="$HOME/Library/Caches/electron-builder/nsis/nsis-3.0.4.1/mac/makensis"
if [ ! -x "$NSIS" ]; then
  echo "!! makensis not found: $NSIS"
  exit 3
fi
export NSISDIR="${NSISDIR:-$(cd "$(dirname "$NSIS")/.." && pwd)}"
if [ ! -d "$SRC" ]; then
  echo "!! Windows directory not found: $SRC; run build_windows_edition.sh $EDITION first"
  exit 2
fi

TMP="/tmp/chainchat-${EDITION}-installer.nsi"
cat > "$TMP" <<NSIS
Unicode true
!include "MUI2.nsh"
!include "FileFunc.nsh"
Name "${APP_NAME}"
OutFile "${OUT}"
InstallDir "\$LOCALAPPDATA\\Programs\\${APP_NAME}"
InstallDirRegKey HKCU "Software\\${UNINST}" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma
BrandingText "ChainChat"
Icon "${ICON}"
UninstallIcon "${ICON}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${APP_NAME}"
VIAddVersionKey "FileDescription" "ChainChat blockchain encrypted chat"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "ChainChat"

!define MUI_ABORTWARNING
!define MUI_ICON "${ICON}"
!define MUI_UNICON "${ICON}"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Section "Install"
  ; Close the running old version (Electron app + Python backend) before overwriting, so
  ; ChainChat.exe / chainchat.pak / python.exe are not locked and File copy does not fail.
  ; Note: never add /T here - when the old app launches this installer it is a child of
  ; ChainChat.exe, and taskkill /T would kill the installer too, so nothing appears to happen.
  StrCpy \$1 0
  cc_kill_retry:
    ExecWait 'taskkill /IM ChainChat.exe /F' \$2
    Sleep 1200
    IntOp \$1 \$1 + 1
    IntCmp \$1 3 cc_kill_done cc_kill_retry cc_kill_done
  cc_kill_done:
  SetOutPath "\$INSTDIR"
  File /r "${SRC}/*"
  ; Install marker: record the version actually installed for troubleshooting (path visible in update.log).
  ClearErrors
  FileOpen \$9 "\$INSTDIR\\install-log.txt" w
  FileWrite \$9 "installed ${VERSION}"
  FileClose \$9
  WriteUninstaller "\$INSTDIR\\Uninstall.exe"
  WriteRegStr HKCU "Software\\${UNINST}" "InstallDir" "\$INSTDIR"
  WriteRegStr HKCU "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\${UNINST}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKCU "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\${UNINST}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\${UNINST}" "Publisher" "ChainChat"
  WriteRegStr HKCU "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\${UNINST}" "UninstallString" '"\$INSTDIR\\Uninstall.exe"'
  WriteRegDWORD HKCU "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\${UNINST}" "NoModify" 1
  WriteRegDWORD HKCU "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\${UNINST}" "NoRepair" 1
  \${GetSize} "\$INSTDIR" "/S=0K" \$0 \$1 \$2
  IntFmt \$0 "0x%08X" \$0
  WriteRegDWORD HKCU "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\${UNINST}" "EstimatedSize" "\$0"
  CreateDirectory "\$SMPROGRAMS\\${APP_NAME}"
  CreateShortCut "\$SMPROGRAMS\\${APP_NAME}\\${APP_NAME}.lnk" "\$INSTDIR\\ChainChat.exe"
  CreateShortCut "\$DESKTOP\\${APP_NAME}.lnk" "\$INSTDIR\\ChainChat.exe"
  ExecShell "open" "\$INSTDIR\\ChainChat.exe"
SectionEnd

Section "Uninstall"
  ; Uninstalling also deletes local data (chain, master key, chat history, logs): both editions' data directories
  RMDir /r "\$APPDATA\\ChainChat"
  RMDir /r "\$APPDATA\\ChainChat-Public"
  RMDir /r "\$LOCALAPPDATA\\ChainChat"
  RMDir /r "\$LOCALAPPDATA\\ChainChat-Public"
  Delete "\$DESKTOP\\${APP_NAME}.lnk"
  Delete "\$SMPROGRAMS\\${APP_NAME}\\${APP_NAME}.lnk"
  RMDir "\$SMPROGRAMS\\${APP_NAME}"
  DeleteRegKey HKCU "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\${UNINST}"
  DeleteRegKey HKCU "Software\\${UNINST}"
  RMDir /r "\$INSTDIR"
SectionEnd
NSIS

mkdir -p "$(dirname "$OUT")"
rm -f "$OUT"
"$NSIS" -V2 -INPUTCHARSET UTF8 "$TMP"
echo "EXE: $OUT"
ls -lh "$OUT"
