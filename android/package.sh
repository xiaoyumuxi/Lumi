#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
out=${LUMI_ANDROID_OUT:-$PWD/out}
aar=$out/lumi-mobile.aar
fail() { printf 'Lumi Android: %s\n' "$*" >&2; exit 1; }
[[ "$out" = /* ]] || fail 'LUMI_ANDROID_OUT 必须是绝对路径。'
bash ./build-rust.sh "$@"

default_sdk=$HOME/Library/Android/sdk
if [[ $(uname -s) = Linux ]]; then default_sdk=$HOME/Android/Sdk; fi
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$default_sdk}}
platform=${ANDROID_JAR:-$(python3 - "$sdk" <<'PY'
import pathlib, re, sys
jars = pathlib.Path(sys.argv[1]).glob('platforms/android-*/android.jar')
print(max(jars, key=lambda p: tuple(map(int, re.findall(r'\d+', p.parent.name))), default=''))
PY
)}
[[ -f "$platform" ]] || fail '请设置 ANDROID_HOME 或 ANDROID_JAR。'
compiler=${KOTLINC:-$(command -v kotlinc || true)}
compiler=${compiler:-/Applications/Android Studio.app/Contents/plugins/Kotlin/kotlinc/bin/kotlinc}
[[ -x "$compiler" ]] || fail '找不到 kotlinc；请设置 KOTLINC 为可执行文件路径。'

work=$(mktemp -d "$out/build.XXXXXX")
trap 'rm -rf "$work"' EXIT
stage=$work/app
mkdir "$stage"
"$compiler" src/*.kt -classpath "$platform" -jvm-target 1.8 \
    -include-runtime -d "$work/vpn-full.jar"

# Only shrink Kotlin dependencies. NSH dexes the app and packages the native library.
r8="$sdk/build-tools/${ANDROID_BUILD_TOOLS_VERSION:-36.0.0}/lib/d8.jar"
[[ -f "$r8" ]] || fail "找不到 SDK R8: $r8"
cat > "$work/vpn.pro" <<'PRO'
-dontoptimize
-dontobfuscate
# D8 desugars lambda bootstraps; Kotlin nullability annotations are compile-only.
-dontwarn java.lang.invoke.LambdaMetafactory
-dontwarn org.jetbrains.annotations.NotNull
-dontwarn org.jetbrains.annotations.Nullable
-keep class io.github.xiaoyumuxi.lumi.** { *; }
PRO
java -cp "$r8" com.android.tools.r8.R8 --release --classfile \
    --lib "$platform" --pg-conf "$work/vpn.pro" \
    --output "$stage/lumi-vpn.jar" "$work/vpn-full.jar"
mkdir "$stage/ui"
cp "$aar" ../theme.json "$stage/"
cp -R ../ui/src ../ui/Cargo.toml ../ui/Cargo.lock "$stage/ui/"
mkdir -p "$stage/rill/types"
cp -R ../rill/types/src ../rill/types/Cargo.toml "$stage/rill/types/"
cp -R ../assets "$stage/"
python3 - "$stage/nsh.json" <<'PY'
import json, pathlib, sys
config = json.loads(pathlib.Path('../nsh.json').read_text())
config['android']['libraries'] = ['lumi-mobile.aar', 'lumi-vpn.jar']
pathlib.Path(sys.argv[1]).write_text(json.dumps(config, indent=2) + '\n')
PY

# Releases must keep one signing key, or Android refuses to update in place.
# Without it, sign test builds with a throwaway key (never a persistent debug one).
keystore=$work/signing.p12
if [[ -n "${LUMI_ANDROID_KEYSTORE_B64:-}" ]]; then
    [[ -n "${LUMI_ANDROID_KEYSTORE_PASSWORD:-}" ]] || fail '缺少 LUMI_ANDROID_KEYSTORE_PASSWORD。'
    printf '%s' "$LUMI_ANDROID_KEYSTORE_B64" | base64 -d > "$keystore" || fail '无法解码 LUMI_ANDROID_KEYSTORE_B64。'
    export NSH_KEYSTORE_PASSWORD=$LUMI_ANDROID_KEYSTORE_PASSWORD
else
    [[ -z "${LUMI_REQUIRE_RELEASE_KEY:-}" ]] || fail '正式版必须使用固定签名密钥（LUMI_ANDROID_KEYSTORE_B64）。'
    export NSH_KEYSTORE_PASSWORD=$(openssl rand -hex 16)
    keytool -genkeypair -keystore "$keystore" -storetype PKCS12 -alias lumi \
        -storepass:env NSH_KEYSTORE_PASSWORD -keypass:env NSH_KEYSTORE_PASSWORD \
        -keyalg RSA -keysize 2048 -validity 1 -dname 'CN=Lumi Temporary Debug'
fi
cd "$stage"
ANDROID_HOME="$sdk" nsh package --target android --abi arm64-v8a --out "$out" \
    --keystore "$keystore" --key-alias lumi
