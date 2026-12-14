#!/usr/bin/env bash
# For a disposable GitHub runner with KVM and an empty Android 15 image.
set -euo pipefail
app=$(realpath -- "${1:?supply the checked-out pilot}")
signer_root=$(cd -- "$(dirname -- "$0")/.." && pwd)
export JAVA_HOME="$JAVA_HOME_21_X64" PATH="$JAVA_HOME_21_X64/bin:$PATH"
export DESK_ANDROID_MAVEN_CACHE="$GITHUB_WORKSPACE/.sites-runtime/android-maven"
export ANDROID_BUILD_TOOLS_DIR="$ANDROID_HOME/build-tools/35.0.0"
export ANDROID_AVD_HOME="$RUNNER_TEMP/avds"
mkdir -p "$ANDROID_AVD_HOME"
test -c /dev/kvm
sudo setfacl -m "u:$(id -un):rw" /dev/kvm
"$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" 'platforms;android-35' 'build-tools;35.0.0' 'emulator' 'platform-tools' 'system-images;android-35;google_apis;x86_64'
printf 'no\n' | "$ANDROID_HOME/cmdline-tools/latest/bin/avdmanager" create avd --name OktaClean --package 'system-images;android-35;google_apis;x86_64' --device pixel_6
"$ANDROID_HOME/emulator/emulator" -avd OktaClean -port 5554 -no-window -no-snapshot -no-boot-anim -no-audio -gpu swiftshader_indirect >"$RUNNER_TEMP/emulator.log" 2>&1 &
emulator_pid=$!
trap 'kill "$emulator_pid" 2>/dev/null || true' EXIT
adb="$ANDROID_HOME/platform-tools/adb"
timeout 300 "$adb" -s emulator-5554 wait-for-device
for i in {1..120}; do
  if [[ $("$adb" -s emulator-5554 shell getprop sys.boot_completed | tr -d '\r') == 1 ]]; then break; fi
  sleep 2
done
boot=$("$adb" -s emulator-5554 shell getprop sys.boot_completed | tr -d '\r')
[[ $boot == 1 ]]
device=("$adb" -s emulator-5554)
"${device[@]}" shell input keyevent KEYCODE_WAKEUP
"${device[@]}" shell wm dismiss-keyguard
# Restrict the fixture to the app's embedded WebView. The TWA uses the
# browser's separate trust anchors and user-agent, so it cannot attest these records.
if "${device[@]}" shell pm list packages com.android.chrome | tr -d '\r' | grep -Fx 'package:com.android.chrome' >/dev/null; then
  "${device[@]}" shell pm disable-user --user 0 com.android.chrome
  "${device[@]}" shell pm list packages -d com.android.chrome | tr -d '\r' | grep -Fx 'package:com.android.chrome'
fi
"${device[@]}" shell dumpsys webviewupdate | sed -n '/Current WebView package/p'
source_sha=${OKTA_REHEARSAL_SOURCE_SHA:-feccb1b796402b04bc3851fdcb2e33192f9178e6}
if python3 "$signer_root/tests/rehearse.py" "$app" --source-sha "$source_sha" \
  --version-name "${OKTA_REHEARSAL_VERSION_NAME:-2.0.1}" --version-code "${OKTA_REHEARSAL_VERSION_CODE:-13}" \
  --serial emulator-5554 --adb "$adb" --trials 5; then
  exit 0
fi
# Only this clean emulator and its synthetic test account may reach this branch.
"${device[@]}" shell dumpsys window | sed -n '/mCurrentFocus=/p'
"${device[@]}" logcat -d -s AndroidRuntime:E chromium:E WebViewFactory:I ActivityTaskManager:I | tail -65
exit 1
