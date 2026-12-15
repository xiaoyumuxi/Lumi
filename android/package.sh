#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
base=$PWD
out=$base/out
aar=$out/lumicore.aar
fail() { printf 'Lumi Android: %s\n' "$*" >&2; exit 1; }
[[ -s "$aar" ]] || fail "缺少 ${aar}；请先用 gomobile 构建真实的 lumicore.aar。"

sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}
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
unzip -p "$aar" classes.jar > "$work/classes.jar" || fail 'AAR 缺少 classes.jar。'
abis=$(python3 - "$aar" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as aar:
    print(','.join(sorted({p.split('/')[1] for p in aar.namelist()
                           if p.startswith('jni/') and p.endswith('.so') and p.count('/') == 2})))
PY
)
[[ -n "$abis" ]] || fail 'AAR 缺少 jni/<abi>/*.so。'
"$compiler" src/*.kt -classpath "$platform:$work/classes.jar" -jvm-target 1.8 \
    -include-runtime -d "$work/vpn-full.jar"

# Only shrink Kotlin dependencies. NSH dexes the app and the untouched JNI AAR.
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
    --lib "$platform" --classpath "$work/classes.jar" --pg-conf "$work/vpn.pro" \
    --output "$stage/lumi-vpn.jar" "$work/vpn-full.jar"
cp "$aar" ../App.tsx ../theme.json "$stage/"
cp -R ../src ../assets "$stage/"
python3 - "$stage/nsh.json" <<'PY'
import json, pathlib, sys
config = json.loads(pathlib.Path('../nsh.json').read_text())
config['android']['libraries'] = ['lumicore.aar', 'lumi-vpn.jar']
pathlib.Path(sys.argv[1]).write_text(json.dumps(config, indent=2) + '\n')
PY

# Do not let NSH generate a persistent debug keystore.
export NSH_KEYSTORE_PASSWORD=$(openssl rand -hex 16)
keytool -genkeypair -keystore "$work/debug.p12" -storetype PKCS12 -alias lumi \
    -storepass:env NSH_KEYSTORE_PASSWORD -keypass:env NSH_KEYSTORE_PASSWORD \
    -keyalg RSA -keysize 2048 -validity 1 -dname 'CN=Lumi Temporary Debug'
cd "$stage"
ANDROID_HOME="$sdk" nsh package --target android --abi "$abis" --out "$out" \
    --keystore "$work/debug.p12" --key-alias lumi
