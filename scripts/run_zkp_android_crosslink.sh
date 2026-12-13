#!/usr/bin/env bash
set -euo pipefail
sdk_root="${ANDROID_SDK_ROOT:-${ANDROID_HOME:?Android SDK unavailable}}"
ndk_root="$sdk_root/ndk/28.2.13676358"
if [[ ! -f "$ndk_root/source.properties" ]]; then
  "$sdk_root/cmdline-tools/latest/bin/sdkmanager" "ndk;28.2.13676358"
fi
rustup target add --toolchain 1.97.1 armv7-linux-androideabi aarch64-linux-android x86_64-linux-android

# Keep target outputs separate so the protected Android build leaves room for
# the Linux workspace tests that follow it on the same runner.
android_target_dir="$(mktemp -d "${RUNNER_TEMP:?Runner scratch directory unavailable}/zkp-android-target.XXXXXX")"
trap 'rm -rf -- "$android_target_dir"' EXIT
export CARGO_TARGET_DIR="$android_target_dir"

python3 scripts/check_zkp_android_crosslink.py --ndk-root "$ndk_root"
