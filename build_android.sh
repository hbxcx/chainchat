#!/bin/sh
# Build the ChainChat Android APK (requires JDK 17 + Android SDK + Gradle)
set -e
ROOT=$(cd "$(dirname "$0")" && pwd)
export JAVA_HOME=${JAVA_HOME:-$HOME/android-tools/jdk-17.0.21+9/Contents/Home}
export ANDROID_SDK_ROOT=${ANDROID_SDK_ROOT:-$HOME/android-tools/sdk}
GRADLE=${GRADLE:-$HOME/android-tools/gradle-8.2/bin/gradle}
printf 'sdk.dir=%s\n' "$ANDROID_SDK_ROOT" > "$ROOT/android/local.properties"
"$GRADLE" -p "$ROOT/android" --no-daemon "${1:-assembleDebug}"
echo "APK: $ROOT/android/app/build/outputs/apk/debug/app-debug.apk"
