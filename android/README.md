# ChainChat for Android (standalone)

The phone is the node: the APK embeds CPython (Chaquopy) and the same `chainchat` backend, a foreground service keeps it alive and a local WebView loads `http://127.0.0.1:<port>/` — no browser, no desktop dependency.

## Implemented
- The same Python backend / blockchain / P2P / shard code (synced from the project root at build time, never a second copy)
- Foreground service plus WakeLock / WifiLock / MulticastLock, stays online after backgrounding
- Local WebView UI with persistent site data (localStorage)
- Full parity with desktop: admin console, language parameters, three passphrase slots and so on

## Build
```bash
export JAVA_HOME=$HOME/android-tools/jdk-17.0.21+9/Contents/Home
export ANDROID_SDK_ROOT=$HOME/android-tools/sdk
$HOME/android-tools/gradle-8.2/bin/gradle -p android assembleDebug
# output: android/app/build/outputs/apk/debug/app-debug.apk
```
Or open `android/` in Android Studio.

## Install
```bash
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
```
You can also copy the APK to the phone and install it after allowing "install unknown apps".

> The English edition uses `versionCode 6`, lower than the Chinese edition's, so uninstall the old app before installing this one.

## Ports and networking
- UI: a random free port, reachable locally and on the LAN
- P2P from 39600, discovery from 39601 (both step up when occupied)
- The first launch asks for notification permission (the foreground service needs a persistent notification)
