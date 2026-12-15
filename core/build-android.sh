#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

# Linux CI: JDK 17+, Android SDK (platforms;android-35), NDK r28+.
# ANDROID_HOME=/opt/android-sdk ANDROID_NDK_HOME=/opt/android-sdk/ndk/28.2.13676358 bash build-android.sh
: "${ANDROID_HOME:=${ANDROID_SDK_ROOT:-}}"
: "${ANDROID_HOME:?set ANDROID_HOME to the Android SDK directory}"
export ANDROID_HOME
export PATH="$(go env GOPATH)/bin:$PATH"
if ! command -v gomobile >/dev/null || ! command -v gobind >/dev/null; then
  echo 'Install gomobile and gobind from golang.org/x/mobile/cmd before building.' >&2
  exit 1
fi

tags=with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,with_tailscale,badlinkname,tfogo_checklinkname0
out=../android/out/lumicore.aar
mkdir -p "$(dirname "$out")"
gomobile bind -target="${ANDROID_TARGET:-android/arm64}" -androidapi 24 \
  -tags="$tags" -ldflags='-s -w -checklinkname=0 -X github.com/sagernet/sing-box/constant.Version=1.14.9' \
  -o "$out" .
test -s "$out"
