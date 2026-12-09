# ChainChat

A **blockchain-encrypted chat** built on the Python standard library alone, with client and server in one single process: the same process is the browser UI server, the P2P node, the blockchain node and the neighbour shard host. Zero third-party dependencies — `python3 run.py` is all it takes.

Current release: **v0.0.6 (English edition)**. This tree is an all-English build: UI, source comments, strings, scripts and documentation contain no Chinese text.

> **Upgrade note.** The Android package of this English edition uses `versionCode 6`, which is lower than the Chinese edition's. Android refuses to install a package over an app with a higher version code, so **uninstall the old app first** (or wipe its data) before installing `ChainChat-Admin-Android-0.0.6.apk` / `ChainChat-Public-Android-0.0.6.apk`. Desktop editions can be installed independently in separate data directories.

```
python3 run.py
# UI: http://127.0.0.1:8088
```

You can also double-click `Start.command` (macOS) to start it and open the browser.

> Prefer a native app with no browser: see section 8 for the macOS `.app` and the Windows build.

---

## 1. Feature map

### End users

| Requirement | Implementation |
| --- | --- |
| Sign-in page with sign-in / register / certificate import | `login` view; when no certificate is found it prompts "import a certificate or register" and keeps a permanent "certificate import" entry |
| Reach import directly without a certificate | A yellow banner at the top of the sign-in page jumps to `import` in one click |
| Two or more passphrases per ID, up to three | 1–3 slots at registration; the `password` view can add slots (cap from the administrator parameter `max_passwords`, default 3) |
| Each passphrase opens a different chat view | Every slot has its own data key and state file: slot 1 = normal view; slot 2 = a fresh empty view (and, per settings, wipes slot 1's chat data and shards); slot 3 = self-destruct |
| Self-destruct behaviour is configurable | `slot3_self_destruct`; when on, signing in with that passphrase destroys local data and certificates and writes an on-chain `revoke` |
| Friends: add / remove / block | Add (`friend_req`/`friend_acc`), remove (`friend_del`), block/unblock (`block`/`unblock`); blocked messages are refused locally |
| Online list | The "Online" tab lists users visible from this node and neighbours (`/api/online`), searchable by ID or nickname |
| Direct and group chat | Direct messages use X25519 agreement + ChaCha20-Poly1305 end-to-end; group messages wrap the group key for every member's public key |
| Resumable image / file transfer | Files are split by `file_chunk_kb` (64KB by default) and encrypted per chunk; received shards are recorded locally, so "Resume" fetches only what is missing; images also offer "Preview" |
| EXP for time online | `exp_per_min_online` (2 per minute by default) |
| EXP while the node keeps running after the UI closes | `exp_per_min_node` (3 per minute by default) |
| Coins | EXP conversion `coins_per_exp` plus `coins_per_min_online`; coin name, switch and rates are all console-editable |

### Administrators

| Requirement | Implementation |
| --- | --- |
| Configure every feature and parameter | `adminSettings` covers identity/passphrases, feature switches, EXP and coins, storage policy, network and shards — about 30 parameters, all written on-chain as signed transactions and effective on every node at once |
| Toggle the "save history" button | `allow_save_history`; when off, the button disappears from the chat view |
| Choose how many passphrases users get | `max_passwords` (1–3) |
| Exactly one administrator network-wide | The administrator ID is derived from the genesis hash (five random alphanumerics, ambiguous characters excluded) and fixed at chain creation; a second administrator cannot be created and registration refuses that ID |
| Edit / revoke / restore users | The user table in the `admin` panel, per-user revoke and restore (`admin_user` transactions) |
| Enable / disable files, groups, EXP, coins | Corresponding switches, all on-chain, effective immediately |

### Hard requirements

| Requirement | Implementation |
| --- | --- |
| Client and server merged | `run.py` runs one process: `server.py` (HTTP/API) + `net.py` (P2P) share in-memory state |
| LAN / internet auto-discovery without typing addresses | UDP broadcast on `255.255.255.255:<discovery_port>`; several nodes on one machine use `--peer` |
| User data distributed on a blockchain | Registration / profile / friends / blocklist / groups / parameters / shard anchors are all on-chain transactions, synced block by block |
| Keep only the entry locally, delete the rest | Certificates hold only the encrypted entry (an AEAD envelope per slot); chat state is encrypted on disk; in production mode (`test_mode=False`) sign-out deletes state, chat data and the chain copy |
| Entry strictly encrypted, refreshed, expired entries removed | Entries use a scrypt-derived key + AEAD; `entry_ttl_sec` (300s by default) is refreshed by a background thread |
| Extensible | Modular: `crypto` / `shamir` / `chain` / `identity` / `net` / `core` / `server` / `web` |
| Coherent, attractive UI | Dark technical theme with a shared teal (`#37e0c8`) to blue (`#1f9fd0`) primary gradient, amber and coral accents, deliberately avoiding large violet areas |
| Shamir hosting of profile and friendships with failover | `shard_n`/`shard_k` (6/4 by default) GF(256) shards hosted on online neighbours; after a neighbour drops, shards are re-split and a new `shard_anchor` is written |
| Direct/group chat, online users, friends, blocklist, malicious-node defence, file shards | All implemented; `net.py` carries reputation, rate limits and automatic banning via `ban_threshold` |
| Strongest available crypto | ChaCha20-Poly1305 (RFC 8439), X25519 (RFC 7748), Ed25519 (RFC 8032), scrypt + HKDF-SHA256, all self-checked with official RFC vectors |

### The eight views

1. `login` — sign-in
2. `chat` — conversations / friends / groups / online tabs, message pane and file pane
3. `import` — certificate import
4. `profile` — profile editing (avatar symbol, nickname, region, signature, gender, written on-chain)
5. `password` — passphrase change (edit the current slot, add a slot, slot semantics)
6. `register` — registration (1–3 slots, downloads the `.ccert` on success)
7. `adminSettings` — console parameters
8. `admin` — console panels for online/total users, blocks, transactions, shards and logs

---

## 2. Quick start

```
# Single node (default ports: UI 8088 / P2P 39600 / discovery 39601)
python3 run.py

# Custom ports and data directory
python3 run.py --data-dir ./data --ui-port 8088 --p2p-port 39600 --discovery-port 39601

# Cross-machine LAN: just start on both machines, UDP broadcast finds them
# To let other devices on the subnet reach this node's UI, add --host 0.0.0.0
python3 run.py --host 0.0.0.0

# Several nodes on one machine: point them at each other (broadcast ports collide)
python3 run.py --data-dir ./data_b --ui-port 8088 --p2p-port 39700 --discovery-port 39701 --peer 127.0.0.1:39600
```

First run:

1. Open `http://127.0.0.1:8088`.
2. Click "Initialise administrator" and set the administrator passphrase.
3. Register an ordinary user with 1–3 passphrases; the browser downloads a `.ccert` certificate.
4. Sign in with any passphrase to enter the matching view.

---

## 3. Passphrase slot semantics

| Slot | View | Sign-in behaviour |
| --- | --- | --- |
| 1 | Normal chat | Loads slot 1's encrypted state, syncs friends/blocklist from the chain |
| 2 | Fresh empty view | Clears slot 1's local conversations and state file, drops its active sessions and destroys all its shards (local + neighbours) |
| 3 | Self-destruct | Signs an on-chain `revoke` with this slot's Ed25519 key, then destroys the certificate and all local data |

Each slot has an independent Ed25519/X25519 key pair and registration carries `slot_keys`, so transactions from any slot verify network-wide. Envelopes are `cts:{slot: ciphertext}`, encrypted separately for every recipient slot and decrypted with the current slot; the decoy slot only accepts messages from existing friends, accepted requests or fellow group members.

---

## 4. Test mode vs production mode

| | Test mode (`test_mode=True`, default) | Production mode |
| --- | --- | --- |
| Local data | Keeps encrypted state files and a `chain.json` copy for debugging | Sign-out deletes state files, chat data and the chain copy, keeping only the encrypted entry |
| Certificates | Kept | Kept (entry information only) |
| Switching | Console "storage policy" switch | Same; written on-chain and effective network-wide |

---

## 5. Directory layout

```
run.py                 entry point (argument parsing, builds Core / NetNode / UI server)
chainchat/
  crypto.py            ChaCha20 / Poly1305 / AEAD / Ed25519 / X25519 / scrypt+HKDF
  shamir.py            GF(256) k-of-n splitting and recombination
  settings.py          defaults, the administrator-editable whitelist, type coercion and constraints
  chain.py             blocks, transactions, Merkle, PoW, signatures, state folding, chain sync
  identity.py          certificates, multi-slot registration/sign-in/change/add, encrypted state, entry refresh, EXP and coins, self-destruct
  net.py               TCP framing, handshake and AEAD sessions, block/tx/envelope gossip, shard put/get/drop, UDP discovery, reputation and banning
  core.py              message crypto and conversation archive, offline mailbox, file shards, Shamir hosting and restore, friends/groups, admin stats
  server.py            hand-rolled http.server router, static assets and every /api
  web/index.html       single-page shell
  web/style.css        dark technical theme
  web/app.js           eight views, interaction, polling, sharded upload/download
tests/smoke_api.py     single-node smoke test
tests/smoke_cross.py   two-node integration test (link/messages/files/shard restore/chain agreement)
desktop_entry.py       headless backend entry for desktop (port fallback, READY protocol, exit cleanup)
desktop/main.swift     WKWebView native shell (single instance, menus, splash, save bridge, backend kill on close)
desktop/makeicon.swift app icon drawing script
build_app.sh           one-shot .app / zip build (universal binary + icns + signing)
```

---

## 6. Main API

All under `/api/`, authenticated with the `X-Token` header.

`bootstrap`, `admin/init`, `register`, `login`, `logout`, `me`, `password/change`, `password/add`, `cert/export`, `cert/import`, `certs`, `profile/update`, `friends/add|accept|remove|block|unblock`, `online`, `search`, `groups/create`, `group/message`, `messages`, `files/manifest`, `files/chunk` (GET/POST), `files/complete`, `chain`, `peers`, `shard/replicate`, `logs`, `admin/stats`, `admin/settings`, `admin/user`

---

## 7. Testing

```
# Terminal 1: a single node (creates data)
python3 run.py --data-dir /tmp/cc_a --ui-port 8091 --p2p-port 39701 --discovery-port 39702
# Terminal 2
python3 tests/smoke_api.py http://127.0.0.1:8091

# Terminal 3: a second node joining
python3 run.py --data-dir /tmp/cc_b --ui-port 8092 --p2p-port 39711 --discovery-port 39712 --peer 127.0.0.1:39701
# Terminal 4
python3 tests/smoke_cross.py http://127.0.0.1:8091 http://127.0.0.1:8092 /tmp/cc_b
```

`smoke_cross.py` verifies that B syncs A's chain on first contact, A accepts B's registration block, messages flow both ways, a 6KB cross-node file is reassembled from shards held by remote neighbours, and after deleting local state `recovered=True` restores from neighbour shards with matching heights and checks.

---

## 7.5 Administrator ID and UI text (console-editable)

- **The administrator ID is no longer the weak `ADMIN`**: it is derived from the genesis hash as five random alphanumerics (ambiguous characters removed), fixed at creation and identical everywhere; an existing chain keeps its real on-chain administrator ID.
- **UI text**: the console's "system parameters" page has a "UI text" block with 30+ strings for sign-in, registration, import, chat empty states and the first-run guide; empty values fall back to defaults and saves apply at once (they live on-chain and sync to every node).
- **Sign-in announcements**: add or delete announcement blocks (title + body) on the same page; they appear on every node's sign-in page.
- **Per-row hiding**: each text row has a "hide" checkbox; checked rows disappear (for example the end-to-end encryption line, the local certificate line, slot labels and announcement feature entries).
- **Node status bar toggle**: "feature switches -> show node status bar" is off by default, hiding "node · height · online · neighbours" from users while administrators still see statistics.
- **No remembered IDs**: the sign-in page never pre-fills or suggests user IDs (`autocomplete=off`); it only shows "local certificates: N".
- **Certificate import**: the import picker is an overlay `input[type=file]`, so it opens in WKWebView too and fills the field automatically.
- **Key derivation**: PBKDF2-HMAC-SHA256 with 200,000 iterations, because macOS ships `/usr/bin/python3` (3.9.6) without `scrypt`; the legacy scrypt algorithm is still accepted where available.

## 8. Desktop apps

**macOS**: `ChainChat.app` hosts this web UI in a native `WKWebView` while the bundled Python code runs the backend. No browser, nothing to install — only the system `/usr/bin/python3` that ships with macOS 12+.

```
./build_app.sh
# outputs
dist/ChainChat.app            # double-click, or drag into /Applications
dist/ChainChat-macOS.zip      # for sharing
dist/ChainChat-macOS.dmg      # disk image (drag into Applications after mounting)

ditto dist/ChainChat.app /Applications/ChainChat.app
```

Behaviour: a native window (1180x840, resizable, size remembered) with `ChainChat / Edit / View / Window` menus; the backend starts in the same process with an OS-assigned UI port, so it never fights the browser build for 8088; P2P uses 39600/39601 and steps up in tens when occupied; a second double-click raises the existing window; closing sends `SIGTERM` and frees the ports; data lives in `~/Library/Application Support/ChainChat/data` (admin) or `.../ChainChat-Public/data` (public) with `app.log` one level above; the four-step first-run guide appears once and is stored in `UserDefaults` (`com.chainchat.desktop onboarded`), with `localStorage` in the browser build; saves (`.ccert`, history, chat files, image previews) go through the WKWebView bridge into `~/Downloads` with `-1`/`-2` suffixes and a Finder reveal.

**Signing and notarisation**

```
security find-identity -v -p codesigning
SIGN_ID="Developer ID Application: Your Name (TEAMID)" ./build_app.sh
xcrun notarytool store-credentials chainchat-notary \
  --apple-id "you@example.com" --team-id TEAMID --password "app-specific-password"
./notarize.sh dist/ChainChat-macOS.dmg
spctl -a -vv -t open --context context:primary-signature dist/ChainChat-macOS.dmg
```

Without a developer account the default ad-hoc signature is fine locally; on another Mac, right-click "Open" once or run `xattr -dr com.apple.quarantine ChainChat.app`. Notarisation is recommended for wider distribution.

**Windows (.exe window, no browser)**: Electron window + bundled CPython 3.9, sharing the same `chainchat` backend and web UI with macOS and Android; no browser, no WebView2/.NET.

```
./build_windows.sh            # cross-builds from macOS/Linux too
# dist/ChainChat-Windows-x64.zip  -> unzip and double-click ChainChat.exe
```

Structure: `ChainChat.exe` (Electron 28) -> `resources/app` (window shell) -> `resources/backend` (`chainchat/` + `desktop_entry.py`) -> `resources/python` (official Python 3.9.13 embeddable with `_ssl`/`socket`/VC runtime).

* Data: `%APPDATA%\ChainChat\data` (admin) or `%APPDATA%\ChainChat-Public\data` (public), `app.log` one level above; uninstalling means deleting that directory.
* Allow "Private networks" if Windows Firewall prompts, or phones on the same Wi-Fi will not find the node.
* Saves use `dialog.showSaveDialog`, so the user chooses the folder.
* Single-instance lock; closing kills the Python process tree with `taskkill /T /F` and frees the ports.
* Not code-signed: SmartScreen may warn about an unknown publisher; click "More info -> Run anyway". An Authenticode certificate is recommended for distribution.
* Requires 64-bit Windows 10/11.

---

## 9. Phones and tablets

A phone needs no app on the same Wi-Fi: the Mac is both the chat client and the node, and the phone is a second screen.

```
1. Open ChainChat.app on the Mac (keep it running)
2. Menu: Help -> Phone / tablet access...
3. Scan the QR code with the phone camera, or type the shown http://192.168.x.x:port/
```

* The desktop build listens on `0.0.0.0`, so the LAN can reach it; the browser build still defaults to `127.0.0.1` — use `--host 0.0.0.0` to share it.
* Small screens are handled: the sign-in page hides the brand bar, forms are single-column, inputs are 16px (no iOS zoom), buttons are 44px tall, and the chat sidebar collapses into a list with a back button.
* For a full-screen "app" feel, add to the home screen (Safari share sheet or Chrome menu); `manifest.json` and 192/512 icons ship with it.
* If it does not open, check the firewall (allow ChainChat in System Settings > Network > Firewall) and that both devices are on the same subnet without AP isolation.
* Anyone on the LAN who knows the address sees the sign-in page (they still need your ID plus passphrase or certificate), so quit the app after using public Wi-Fi.

**Android (the phone as its own node)**: `android/` is a native project with CPython 3.9 (Chaquopy) and exactly the same `chainchat` backend; a foreground service keeps it alive and a local WebView loads `http://127.0.0.1:<port>/`.

```
./build_android.sh        # needs JDK 17 + Android SDK (or open android/ in Android Studio)
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

* Foreground service plus WakeLock/WifiLock/MulticastLock keep it online across lock screen and backgrounding; notification permission is requested on first launch.
* Random free UI port; P2P from 39600 and discovery from 39601, matching desktop, so same-Wi-Fi nodes find each other.
* Data lives in the app-private `filesDir/data` and uninstalling clears it; certificates save through the system "save as" panel (SAF) and chat files go to `Download/ChainChat`.
* `syncPython` copies `desktop_entry.py`, `android_boot.py`, `chainchat/**` and `chainchat/web/**` into the APK at build time, so the backend exists once. See [android/README.md](android/README.md).

For a phone acting as a standalone node without the APK, Termux can run the same code; scripts live in `mobile/termux/` and steps in [mobile/README.md](mobile/README.md). iOS is limited by backgrounding and needs an experimental path such as a-Shell or a dedicated native light node.

---

## 10. Known limitations

* ChaCha20 is pure Python at a few MB/s per connection, fine for text and small files; raise `file_chunk_kb` in the console for bigger files or use a production deployment.
* Several nodes on one machine collide on the UDP broadcast port and need `--peer`; real LAN machines need no arguments.
* No NAT traversal (no STUN/TURN): internet direct connections need a reachable port or port mapping; use `--peer` to any reachable node across subnets.
* `entry_ttl_sec` refresh depends on a background thread, so machine sleep can delay it.
* On narrow built-in windows (<820px) the conversation list and chat area stack, the list hides once a conversation opens and a back arrow appears at the top.
