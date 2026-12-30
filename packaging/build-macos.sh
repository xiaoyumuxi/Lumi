#!/usr/bin/env bash
set -euo pipefail

mode="test"
out_dir=""

usage() {
  echo "Usage: $0 [--mode test|release] [--out <dir>]" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)
      [[ $# -ge 2 ]] || usage
      mode="$2"
      shift 2
      ;;
    --out)
      [[ $# -ge 2 ]] || usage
      out_dir="$2"
      shift 2
      ;;
    -h|--help)
      usage
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage
      ;;
  esac
done

case "$mode" in
  test|release) ;;
  *) echo "Invalid --mode: $mode (expected test or release)" >&2; exit 1 ;;
esac

if [[ "$(uname -s)" != "Darwin" || "$(uname -m)" != "arm64" ]]; then
  echo "build-macos.sh must run on macOS arm64" >&2
  exit 1
fi

script_dir="$(cd "$(dirname "$0")" && pwd)"
root_dir="$(cd "$script_dir/.." && pwd)"
out_dir="${out_dir:-$script_dir/out}"
mkdir -p "$out_dir"

for tool in nsh cargo go jq curl zip ditto hdiutil codesign lipo; do
  command -v "$tool" >/dev/null || { echo "Missing required tool: $tool" >&2; exit 1; }
done

nsh_version="$(nsh --version)"
[[ "$nsh_version" =~ ^nsh\ 0\.11\.[0-9]+([[:space:]]|$) ]] || {
  echo "Expected longbridge/nsh 0.11.x, got: $nsh_version" >&2
  exit 1
}

version="$(jq -r '.version' "$root_dir/nsh.json")"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
  echo "Invalid nsh.json version: $version" >&2
  exit 1
}

sign_identity="-"
notary_profile=""
if [[ "$mode" == "release" ]]; then
  sign_identity="${LUMI_MAC_IDENTITY:-}"
  notary_profile="${LUMI_NOTARY_PROFILE:-}"
  [[ "$sign_identity" =~ ^Developer\ ID\ Application:\ .+\ \([A-Z0-9]{10}\)$ ]] || {
    echo "Release requires full LUMI_MAC_IDENTITY (Developer ID Application: Name (TEAMID))" >&2
    exit 1
  }
  [[ -n "$notary_profile" && "$notary_profile" != -* ]] || {
    echo "Release requires LUMI_NOTARY_PROFILE" >&2
    exit 1
  }
  identity_count="$(security find-identity -v -p codesigning | grep -cF "\"$sign_identity\"" || true)"
  [[ "$identity_count" -eq 1 ]] || {
    echo "Missing or ambiguous signing identity: $sign_identity" >&2
    exit 1
  }
  xcrun --find notarytool >/dev/null
  xcrun --find stapler >/dev/null
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/lumi-mac-XXXXXX")"
cleanup() {
  rm -rf "$work"
}
trap cleanup EXIT

stage_ui() {
  local src="$1"
  local rel
  local fixed_inputs=(
    nsh.json
    theme.json
    assets/mark.png
    assets/lumi.png
    assets/lumi-mac.png
    assets/lumi.svg
    ui/Cargo.toml
    ui/Cargo.lock
    ui/src/lib.rs
    rill/types/Cargo.toml
    rill/types/src/lib.rs
  )
  for rel in "${fixed_inputs[@]}"; do
    [[ -f "$root_dir/$rel" && ! -L "$root_dir/$rel" ]] || {
      echo "Invalid UI input: $rel" >&2
      exit 1
    }
    mkdir -p "$src/$(dirname "$rel")"
    cp "$root_dir/$rel" "$src/$rel"
  done
  while IFS= read -r -d '' file; do
    rel="${file#"$root_dir/"}"
    [[ -f "$file" && ! -L "$file" ]] || {
      echo "Invalid UI source file: $rel" >&2
      exit 1
    }
    mkdir -p "$src/$(dirname "$rel")"
    cp "$file" "$src/$rel"
  done < <(find "$root_dir/ui/src" -type f -name '*.rs' -print0)

  jq -e '
    ((.rust == "ui") or (.rust == "./ui") or (.rust == "ui/") or (.rust == "./ui/"))
    and (.root | type == "string" and (gsub("^\\s+|\\s+$"; "") | length > 0))
    and ((.entry // null) | not)
  ' "$src/nsh.json" >/dev/null || {
    echo "Expected NSH Rust root in nsh.json with rust: ui" >&2
    exit 1
  }
}

echo "==> Staging UI sources"
src_dir="$work/source"
stage_ui "$src_dir"

echo "==> Packaging UI with $nsh_version"
nsh_out="$work/nsh-out"
(
  cd "$src_dir"
  unset NSH_RUNTIME
  nsh package . --target macos --arch arm64 --out "$nsh_out"
)
app="$nsh_out/Lumi.app"
bin_dir="$app/Contents/MacOS"
[[ -d "$app" && -f "$bin_dir/Lumi" ]] || {
  echo "Unexpected macOS NSH bundle layout" >&2
  exit 1
}
mv "$bin_dir/Lumi" "$bin_dir/Lumi-ui"

echo "==> Building Rust core, worker, TUN helper, and launcher (reusing target/)"
triple="aarch64-apple-darwin"
rill_target="${LUMI_RILL_TARGET_DIR:-$root_dir/rill/target}"
launcher_target="${LUMI_LAUNCHER_TARGET_DIR:-$script_dir/launcher/target}"
(
  cd "$root_dir/rill"
  cargo build --locked --release --target "$triple" --target-dir "$rill_target" \
    -p lumi-core -p rill -p lumi-tun-helper --bins
)
(
  cd "$script_dir/launcher"
  cargo build --locked --release --target "$triple" --target-dir "$launcher_target" \
    --bin lumi-launcher
)
cp "$launcher_target/$triple/release/lumi-launcher" "$bin_dir/Lumi"
cp "$rill_target/$triple/release/lumi-core" "$bin_dir/lumi-core"
cp "$rill_target/$triple/release/rill" "$bin_dir/rill"
cp "$rill_target/$triple/release/lumi-tun-helper" "$bin_dir/lumi-tun-helper"
chmod 755 "$bin_dir/Lumi" "$bin_dir/Lumi-ui" "$bin_dir/lumi-core" "$bin_dir/rill" "$bin_dir/lumi-tun-helper"

echo "==> Building Go Tailscale helper"
mkdir -p "$work/go"
(
  cd "$root_dir/tailscale-helper"
  CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 \
    go build -trimpath -ldflags '-s -w' -o "$work/go/lumi-tailscale" ./cmd/lumi-tailscale
)
cp "$work/go/lumi-tailscale" "$bin_dir/lumi-tailscale"
chmod 755 "$bin_dir/lumi-tailscale"

echo "==> Signing app bundle ($mode)"
sign_flags=(--force --sign "$sign_identity" --options runtime)
if [[ "$mode" == "release" ]]; then
  sign_flags+=(--timestamp)
else
  sign_flags+=(--timestamp=none)
fi
for name in Lumi-ui lumi-core rill lumi-tailscale lumi-tun-helper; do
  codesign "${sign_flags[@]}" "$bin_dir/$name"
done
codesign "${sign_flags[@]}" "$app"
codesign --verify --deep --strict "$app"

if [[ "$mode" == "release" ]]; then
  echo "==> Notarizing and stapling app bundle"
  submission="$work/notarize.zip"
  ditto -c -k --sequesterRsrc --keepParent "$app" "$submission"
  receipt="$(xcrun notarytool submit "$submission" --keychain-profile "$notary_profile" --wait --output-format json)"
  status="$(printf '%s' "$receipt" | jq -r '.status // empty')"
  [[ "$status" == "Accepted" ]] || {
    echo "Notarization failed: $receipt" >&2
    exit 1
  }
  xcrun stapler staple "$app"
fi

echo "==> Verifying packaged archive"
archive="$work/desktop.zip"
verify_root="$work/verify"
ditto -c -k --sequesterRsrc --keepParent "$app" "$archive"
ditto -x -k "$archive" "$verify_root"
verified_app="$verify_root/Lumi.app"
verified_bin="$verified_app/Contents/MacOS"

bundle_exec="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$verified_app/Contents/Info.plist")"
[[ "$bundle_exec" == "Lumi" ]] || { echo "Wrong CFBundleExecutable: $bundle_exec" >&2; exit 1; }

for name in Lumi Lumi-ui lumi-core rill lumi-tailscale lumi-tun-helper; do
  binary="$verified_bin/$name"
  [[ -x "$binary" ]] || { echo "Binary not executable: $name" >&2; exit 1; }
  arch="$(lipo -archs "$binary")"
  [[ "$arch" == "arm64" ]] || { echo "Expected arm64 for $name, got: $arch" >&2; exit 1; }
  codesign --verify --strict "$binary"
  if [[ "$mode" == "release" ]]; then
    details="$(codesign -dvvv "$binary" 2>&1)"
    grep -qx "Authority=$sign_identity" <<< "$details" || { echo "Missing Authority in $name" >&2; exit 1; }
    grep -q '(runtime)' <<< "$details" || { echo "Missing hardened runtime in $name" >&2; exit 1; }
    grep -q 'Timestamp=' <<< "$details" || { echo "Missing timestamp in $name" >&2; exit 1; }
  fi
done
codesign --verify --deep --strict --verbose=2 "$verified_app"
if [[ "$mode" == "release" ]]; then
  xcrun stapler validate "$verified_app"
  spctl --assess --type execute --verbose=2 "$verified_app"
fi

resources="$verified_app/Contents/Resources/nsh"
[[ ! -e "$resources/bundle.nshc" ]] || { echo "Unexpected TSX bundle in Rust app" >&2; exit 1; }
[[ -f "$resources/app.json" ]] || { echo "Missing NSH app.json" >&2; exit 1; }
for key in id name version; do
  expected="$(jq -r ".$key" "$src_dir/nsh.json")"
  actual="$(jq -r ".$key" "$resources/app.json")"
  [[ "$actual" == "$expected" ]] || { echo "app.json mismatch for $key: $actual != $expected" >&2; exit 1; }
done
for name in Lumi lumi-core rill lumi-tailscale lumi-tun-helper; do
  cmp -s "$bin_dir/$name" "$verified_bin/$name" || { echo "Archive binary mismatch: $name" >&2; exit 1; }
done

echo "==> Smoke-testing bundled lumi-core daemon"
smoke_dir="$work/smoke"
mkdir -m 700 "$smoke_dir"
# Pick 4 distinct unused localhost ports via awk/python-free check using a quick bind or python? Use ruby/perl? Actually python-free: nc isn't great for port picking; check with a simple loop + nc/lsof, or use built-in port range probe.
find_free_port() {
  local p
  for _ in $(seq 1 50); do
    p=$((20000 + RANDOM % 30000))
    if ! lsof -iTCP:"$p" -sTCP:LISTEN -nP >/dev/null 2>&1; then
      printf '%s\n' "$p"
      return 0
    fi
  done
  return 1
}
listen_port="$(find_free_port)"
ipc_port="$(find_free_port)"
mixed_port="$(find_free_port)"
api_port="$(find_free_port)"
while [[ "$ipc_port" == "$listen_port" ]]; do ipc_port="$(find_free_port)"; done
while [[ "$mixed_port" == "$listen_port" || "$mixed_port" == "$ipc_port" ]]; do mixed_port="$(find_free_port)"; done
while [[ "$api_port" == "$listen_port" || "$api_port" == "$ipc_port" || "$api_port" == "$mixed_port" ]]; do api_port="$(find_free_port)"; done

jq -n --argjson mixed "$mixed_port" --argjson api "$api_port" \
  '{mode: "global", engine: "rill", mixedPort: $mixed, apiPort: $api, activeProfileId: "test"}' \
  > "$smoke_dir/settings.json"
cat > "$smoke_dir/profiles.json" <<'JSON'
[{"id":"test","format":"Clash","rawConfig":"proxies: [{name: test, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-2222-4333-8444-555555555555}]"}]
JSON

daemon_pid=""
stop_daemon() {
  if [[ -n "$daemon_pid" ]] && kill -0 "$daemon_pid" 2>/dev/null; then
    kill "$daemon_pid" 2>/dev/null || true
    for _ in $(seq 1 50); do
      kill -0 "$daemon_pid" 2>/dev/null || break
      sleep 0.2
    done
    kill -9 "$daemon_pid" 2>/dev/null || true
    wait "$daemon_pid" 2>/dev/null || true
  fi
}

(
  cd "$smoke_dir"
  for var in $(env | awk -F= '/^[Ll][Uu][Mm][Ii]_[Rr][Ii][Ll][Ll]_/{print $1}'); do
    unset "$var"
  done
  exec "$verified_bin/lumi-core" daemon \
    --listen "127.0.0.1:$listen_port" \
    --ipc "127.0.0.1:$ipc_port" \
    --data-dir "$smoke_dir"
) &
daemon_pid=$!

smoke_ok=0
for _ in $(seq 1 125); do
  if ! kill -0 "$daemon_pid" 2>/dev/null; then
    break
  fi
  if status_json="$(curl -sf --max-time 1 "http://127.0.0.1:$listen_port/api/v1/status" 2>/dev/null)"; then
    if printf '%s' "$status_json" | jq -e '
      .supervisor == "lumi-rust"
      and .engine == "rill"
      and .coreState == "running"
      and (.workerPid // 0) > 0
      and .tailscaleEmbedded == true
    ' >/dev/null 2>&1; then
      smoke_ok=1
      break
    fi
  fi
  sleep 0.2
done
stop_daemon
[[ "$smoke_ok" -eq 1 ]] || { echo "Bundled lumi-core smoke test failed" >&2; exit 1; }

if [[ "${LUMI_VERIFY_RUNNER:-}" == github-hosted ]]; then
  echo "==> Checking macOS launcher restart via Launch Services"
  python3 -I "$script_dir/verify-macos.py" "$verified_app" "$smoke_dir"
fi

echo "==> Writing update archive and DMG"
update_zip_name="Lumi-${version}-macOS-arm64.update.zip"
if [[ "$mode" == "release" ]]; then
  dmg_name="Lumi-${version}-macOS-arm64.dmg"
else
  dmg_name="Lumi-${version}-macOS-arm64-test.dmg"
fi

# Reject symlinks inside the app bundle and build a deterministic zip.
if find "$verified_app" -type l | grep -q .; then
  echo "Unexpected symlink in app bundle" >&2
  find "$verified_app" -type l >&2
  exit 1
fi
zip_stage="$work/update-stage"
cp -R "$verified_app" "$zip_stage"
find "$zip_stage" -type f -exec touch -t 202601010000 {} +
(
  cd "$zip_stage"
  LC_ALL=C find . -type f | sed 's|^\./||' | sort | zip -X -9 -@ "$work/$update_zip_name" >/dev/null
)
mv "$work/$update_zip_name" "$out_dir/$update_zip_name"

image_dir="$work/image"
mkdir -p "$image_dir"
mv "$verified_app" "$image_dir/Lumi.app"
ln -s /Applications "$image_dir/Applications"
hdiutil create -volname Lumi -srcfolder "$image_dir" -format ULMO "$work/$dmg_name"
hdiutil verify "$work/$dmg_name"
mv "$work/$dmg_name" "$out_dir/$dmg_name"

dmg_size="$(wc -c < "$out_dir/$dmg_name" | tr -d ' ')"
zip_size="$(wc -c < "$out_dir/$update_zip_name" | tr -d ' ')"
awk -v name="$dmg_name" -v size="$dmg_size" 'BEGIN {
  baseline = 69685931;
  printf "%s: %d bytes (%.2f%% smaller than v0.0.1)\n", name, size, (1 - size / baseline) * 100
}'
echo "Update archive: $update_zip_name: $zip_size bytes"
