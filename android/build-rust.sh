#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
fail() { printf 'Lumi Android: %s\n' "$*" >&2; exit 1; }
out=${LUMI_ANDROID_OUT:-$PWD/out}
[[ "$out" = /* ]] || fail 'LUMI_ANDROID_OUT 必须是绝对路径。'
profile=${1:-${LUMI_ANDROID_PROFILE:-release}}
case "$profile" in
    release|debug) ;;
    *) fail '构建模式必须是 release 或 debug。' ;;
esac

case $(uname -s) in
    Darwin) host=darwin-x86_64; default_sdk=$HOME/Library/Android/sdk ;;
    Linux) host=linux-x86_64; default_sdk=$HOME/Android/Sdk ;;
    *) fail '仅支持 macOS 和 Linux。' ;;
esac
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$default_sdk}}
ndk=${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-$sdk/ndk/28.2.13676358}}
bin=$ndk/toolchains/llvm/prebuilt/$host/bin
target=aarch64-linux-android
cc=$bin/${target}24-clang
[[ -x "$cc" ]] || fail "找不到 $cc；请设置 ANDROID_NDK_HOME。"
export CC_aarch64_linux_android="$cc"
export CXX_aarch64_linux_android="$cc++"
export AR_aarch64_linux_android="$bin/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$cc"

manifest=$PWD/../rill/mobile/Cargo.toml
[[ -f "$manifest" ]] || fail "找不到 $manifest"
args=(--locked --manifest-path "$manifest" --package lumi-mobile --lib --target "$target" --target-dir "$out/target")
if [[ "$profile" = release ]]; then args+=(--release); fi
cargo rustc "${args[@]}" -- -C link-arg=-Wl,-z,max-page-size=16384

# NSH expects an AAR with a valid classes.jar even for native-only libraries.
aar_stage=$(mktemp -d "${TMPDIR:-/tmp}/lumi-aar-XXXXXX")
trap 'rm -rf "$aar_stage"' EXIT
mkdir -p "$aar_stage/jni/arm64-v8a"
cat > "$aar_stage/AndroidManifest.xml" <<'XML'
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="io.github.xiaoyumuxi.lumi.mobile"><uses-sdk android:minSdkVersion="24"/></manifest>
XML
# Empty ZIP End of Central Directory (22 bytes) — valid empty classes.jar without python.
printf '\x50\x4b\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0' > "$aar_stage/classes.jar"
cp "$out/target/$target/$profile/liblumi_mobile.so" "$aar_stage/jni/arm64-v8a/liblumi_mobile.so"

# Build embedded userspace Tailscale helper (lumi-tailscale) as an arm64-v8a
# executable packaged under jni/arm64-v8a/ so Android 10+ W^X allows execve
# from nativeLibraryDir without gomobile.
command -v go >/dev/null 2>&1 || fail '找不到 go；构建内置 Tailscale 小核需要 Go 工具链。'
tsnet_dir=$PWD/../tailscale-helper
[[ -d "$tsnet_dir" ]] || fail "找不到 $tsnet_dir"
(
    cd "$tsnet_dir"
    CC="$cc" GOOS=android GOARCH=arm64 CGO_ENABLED=1 \
        go build -trimpath \
        -ldflags="-s -w -extldflags=-Wl,-z,max-page-size=16384" \
        -o "$aar_stage/jni/arm64-v8a/liblumi_tailscale.so" \
        ./cmd/lumi-tailscale
)

rm -f "$out/lumi-mobile.aar"
(cd "$aar_stage" && zip -q -r "$out/lumi-mobile.aar" AndroidManifest.xml classes.jar jni/arm64-v8a/liblumi_mobile.so jni/arm64-v8a/liblumi_tailscale.so)
