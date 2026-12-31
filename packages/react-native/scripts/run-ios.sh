#!/usr/bin/env bash
# Builds the app in example/, runs it in a simulator, and saves what it logs in build/phone.log.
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
xcrun simctl spawn "$device" log stream --style compact --level debug --predicate 'process == "ChatlyPhoneTest"' >build/phone.log &
sleep 5
xcrun simctl launch "$device" com.chatlysdk.phonetest
for _ in $(seq 60); do
  sleep 2
  node scripts/phone-test.mjs complete build/phone.log && exit 0
done
grep -vE 'com.apple|CFNetwork' build/phone.log | tail -60
exit 1
