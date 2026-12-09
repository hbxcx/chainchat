#!/bin/bash
# ChainChat uninstall cleanup (macOS)
# Double-click to delete all local data of ChainChat / ChainChat-Public (chain, network code, certificate,
# chat history, file shards, logs, installers) plus the master key in the system keychain, optionally the app itself.
# The same scope as the third-passphrase self-destruct.

set -u

echo "==============================================="
echo " ChainChat local data wipe"
echo "==============================================="
echo "The following will be deleted:"
echo "  ~/Library/Application Support/ChainChat"
echo "  ~/Library/Application Support/ChainChat-Public"
echo "  the ChainChat-AtRest master key in the keychain"
echo "(chain, friends, chat history, certificates, files and logs all disappear for good)"
echo
printf "Confirm the wipe? Type yes and press Enter: "
read -r ans
if [ "$ans" != "yes" ]; then
  echo "Cancelled."
  exit 1
fi

# 1. Quit the running app
osascript -e 'tell application "ChainChat Admin" to quit' >/dev/null 2>&1
osascript -e 'tell application "ChainChat" to quit' >/dev/null 2>&1
pkill -f "ChainChat" >/dev/null 2>&1
sleep 1

# 2. Compute the keychain account from the data path and delete the master key
for base in "$HOME/Library/Application Support/ChainChat" "$HOME/Library/Application Support/ChainChat-Public"; do
  for sub in "$base/data" "$base"; do
    acct=$(printf '%s' "$sub" | shasum -a 256 | awk '{print substr($1,1,24)}')
    security delete-generic-password -s ChainChat-AtRest -a "$acct" >/dev/null 2>&1 \
      && echo "deleted keychain master key: $sub" \
      || true
  done
done

# 3. Delete the data directories (including app.log / app.log.1)
for d in "$HOME/Library/Application Support/ChainChat" "$HOME/Library/Application Support/ChainChat-Public"; do
  if [ -d "$d" ]; then
    rm -rf "$d" && echo "deleted: $d"
  fi
done

# 4. Delete preferences and caches
rm -rf "$HOME/Library/Preferences/com.chainchat."* >/dev/null 2>&1
rm -rf "$HOME/Library/Caches/ChainChat"* >/dev/null 2>&1
rm -rf "$HOME/Library/Saved Application State/com.chainchat."* >/dev/null 2>&1

# 5. Optional: delete the app in /Applications
for app in "/Applications/ChainChat Admin.app" "/Applications/ChainChat.app"; do
  if [ -d "$app" ]; then
    printf "Also delete the app %s? Type yes and press Enter: " "$app"
    read -r ans2
    if [ "$ans2" = "yes" ]; then
      rm -rf "$app" && echo "deleted: $app"
    fi
  fi
done

echo
echo "done: local data wiped."
echo "Empty the Trash as well to leave no trace."
