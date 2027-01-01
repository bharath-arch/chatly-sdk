#!/usr/bin/env bash
# Builds the app in example/, starts it twice on an emulator, and saves what it logs in
# build/phone-1.log and build/phone-2.log.
# For GitHub's Linux runners.
set -euo pipefail
cd "$(dirname "$0")/.."
api=34
tools="$ANDROID_HOME/cmdline-tools/latest/bin"
image="system-images;android-$api;default;x86_64"

(cd example/android && ./gradlew --no-daemon --quiet assembleRelease -PreactNativeArchitectures=x86_64)
apk=example/android/app/build/outputs/apk/release/app-release.apk

echo 'KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"' | sudo tee /etc/udev/rules.d/99-kvm.rules >/dev/null
sudo udevadm control --reload-rules
sudo udevadm trigger --name-match=kvm

yes | "$tools/sdkmanager" --install "$image" emulator platform-tools >/dev/null || true
# avdmanager and the emulator look in different folders if this is not set
export ANDROID_AVD_HOME="$PWD/build/avd"
mkdir -p "$ANDROID_AVD_HOME"
echo no | "$tools/avdmanager" create avd --force --name phone --package "$image"
"$ANDROID_HOME/emulator/emulator" -avd phone -no-window -no-audio -no-boot-anim -no-snapshot -gpu swiftshader_indirect >build/emulator.log 2>&1 &
adb="$ANDROID_HOME/platform-tools/adb"
if ! timeout 400 "$adb" wait-for-device shell 'while [ "$(getprop sys.boot_completed)" != 1 ]; do sleep 2; done'; then
  tail -30 build/emulator.log
  exit 1
fi

"$adb" install -r "$apk"
for start in 1 2; do
  log=build/phone-$start.log
  "$adb" logcat -c
  "$adb" shell am start -W -n com.chatlysdk.phonetest/.MainActivity
  for _ in $(seq 60); do
    sleep 2
    "$adb" logcat -d -s ReactNativeJS:V AndroidRuntime:E >"$log"
    node scripts/phone-test.mjs complete "$log" && break
  done
  node scripts/phone-test.mjs complete "$log" || { "$adb" logcat -d | grep -iE 'chatly|ubjs|ReactNative|AndroidRuntime|FATAL' | tail -80; exit 1; }
  "$adb" shell am force-stop com.chatlysdk.phonetest
done

# The files must be where backups leave them out
"$adb" root && "$adb" wait-for-device
"$adb" shell find /data/data/com.chatlysdk.phonetest/no_backup/chatly-sdk -type f | tee build/files.txt
[ "$(wc -l <build/files.txt)" -ge 4 ]
