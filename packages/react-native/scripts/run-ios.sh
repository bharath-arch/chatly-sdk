#!/usr/bin/env bash
# Builds the app in example/, starts it twice in a simulator, and saves what it logs in
# build/phone-1.log and build/phone-2.log.
# For GitHub's macOS runners.
set -euo pipefail
cd "$(dirname "$0")/.."

(cd example/ios && pod install)
device=$(xcrun simctl list devices available --json |
  node -e 'const { devices } = JSON.parse(require("fs").readFileSync(0)); const phones = Object.entries(devices).filter(([os]) => os.includes("iOS")).sort(([a], [b]) => a.localeCompare(b, "en", { numeric: true })).flatMap(([, list]) => list.filter(({ name }) => name.startsWith("iPhone"))); console.log(phones.at(-1).udid)')
xcrun simctl boot "$device"

if ! (cd example/ios && xcodebuild -workspace ChatlyPhoneTest.xcworkspace -scheme ChatlyPhoneTest -configuration Release \
  -sdk iphonesimulator -destination "id=$device" -derivedDataPath build ONLY_ACTIVE_ARCH=YES) >build/xcode.log 2>&1; then
  grep -E 'error:|error ' build/xcode.log | head -40
  tail -40 build/xcode.log
  exit 1
fi

xcrun simctl bootstatus "$device" -b
xcrun simctl install "$device" example/ios/build/Build/Products/Release-iphonesimulator/ChatlyPhoneTest.app
for start in 1 2; do
  log=build/phone-$start.log
  xcrun simctl spawn "$device" log stream --style compact --level debug --predicate 'process == "ChatlyPhoneTest"' >"$log" &
  logger=$!
  sleep 5
  xcrun simctl launch "$device" com.chatlysdk.phonetest
  for _ in $(seq 60); do
    sleep 2
    node scripts/phone-test.mjs complete "$log" && break
  done
  node scripts/phone-test.mjs complete "$log" || { grep -vE 'com.apple|CFNetwork' "$log" | tail -60; exit 1; }
  xcrun simctl terminate "$device" com.chatlysdk.phonetest
  kill "$logger" || true
done

# Backups must leave the files out
folder="$(xcrun simctl get_app_container "$device" com.chatlysdk.phonetest data)/Library/Application Support/chatly-sdk/default"
find "$folder" -type f
xattr "$folder" | grep com.apple.metadata:com_apple_backup_excludeItem
