# Mobile: running the phone as its own node

Two levels of ambition:

- **Second screen** (the UI on the phone, the node still on the Mac) — already implemented, see section 9 of the main README.
- **The phone as a standalone node** (offline, no Mac, still sending, chaining and hosting shards) — this file covers the realistic routes.

The core requirement is "run this Python code on the phone". Three ways, from cheapest to most expensive:

| Approach | Platform | What must be installed | Independence | Status |
| --- | --- | --- | --- | --- |
| A. Termux running the existing code | Android | Termux + Python (~30MB) | Truly independent, same source | Scripts ready, see `termux/` |
| B. Native APK (embedded Python + WebView) | Android | JDK 17 + Android SDK + Gradle | Truly independent, survives in the background (foreground service) | Build with the bundled toolchain, see `../android/` |
| C. Native iOS app | iOS | Full Xcode + developer account | Limited: iOS suspends background nodes | Not feasible here (no Xcode/iOS SDK) |

## A. Android with Termux (start here, works today)

Termux is a real Linux terminal on Android; with Python installed it runs this project directly, giving you a **phone node**.

```
1. Install Termux (the F-Droid build; the Play Store one is too old)
2. Open Termux and run: termux-setup-storage , then allow file access
3. Copy the whole project folder to internal storage Download/chainchat
   (USB cable, cloud drive, or adb push from the Mac)
4. In Termux run:
   bash ~/storage/downloads/chainchat/mobile/termux/setup.sh
5. Later starts:
   chainchat                            # UI at http://127.0.0.1:8088/
   chainchat --peer 192.168.2.2:39600   # join the node on the Mac, chat across devices
```

The script installs Python, copies the code to `~/chainchat`, creates a `chainchat` command and runs one self-check (`import chainchat.crypto` succeeding is the pass mark). Data lands in `~/chainchat-data`.

Notes:

- Android throttles background processes, so Termux may freeze after long screen-off periods. For an always-on node, disable battery optimisation for Termux and tap "Acquire wakelock" in its notification.
- On the same Wi-Fi, UDP broadcast may be blocked by the router or Android; the reliable option is an explicit `--peer` on both sides. The default P2P port is 39600.
- If the first connection fails, check `curl http://127.0.0.1:8088/api/bootstrap` locally first, then the Wi-Fi subnet.

## B. Native Android APK (toolchain already bundled)

Chaquopy packs CPython and this project into the APK, an Activity shows the `127.0.0.1` UI in a WebView and the Python node runs in a **foreground service**, so closing the UI keeps the node alive.

```
export JAVA_HOME=$HOME/android-tools/jdk-17.0.21+9/Contents/Home
export ANDROID_SDK_ROOT=$HOME/android-tools/sdk
$HOME/android-tools/gradle-8.2/bin/gradle -p android assembleDebug
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```

See `../android/README.md` for details; `../build_android.sh` builds the admin and public editions end to end.

## C. Native iOS app (not possible here)

iOS restrictions are harder:

- Full Xcode (~12GB) plus an Apple developer account are required to install on your own phone;
- Apps cannot listen on a port indefinitely; backgrounding suspends them and the P2P node drops;
- Embedding CPython needs the Python-Apple-support / BeeWare cross-compilation stack.

Workaround: **a-Shell** (it ships python3) can run this project on iPhone — start the node in the terminal and open `127.0.0.1:8088` in Safari. Functionally close to Termux, but iOS background limits still apply, so it is experimental at best. A true standalone iOS node needs a separate native Swift light node (chain sync plus messaging, without shard hosting), which is a different order of project.

## Relation to the desktop build

- The desktop `.app`, the browser build and phone browsers share the same `chainchat/` code and the same on-chain protocol, and nodes talk P2P.
- Termux nodes and Mac nodes can befriend each other, chat directly and in groups, transfer files and host each other's Shamir shards — they only need `--peer` or the same subnet.
