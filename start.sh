#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
CORE_BIN="$DIR/rill/target/debug/lumi-core"
DATA_DIR="${NEXA_DATA_DIR:-$DIR/.lumi-rust-dev}"
LISTEN="${NEXA_LISTEN:-127.0.0.1:9091}"
IPC="${NEXA_IPC:-127.0.0.1:9092}"
PORT="${NEXA_WEB_PORT:-8790}"
[[ $LISTEN =~ ^(127\.0\.0\.1|localhost):[0-9]+$ ]] || { echo 'NEXA_LISTEN must be loopback:port' >&2; exit 1; }
LOCK="${TMPDIR:-/tmp}/nexa-$UID-${LISTEN##*:}.lock"
DAEMON_PID=''
UI_PID=''

# Only connection refusal permits a launch. A slow or unexpected listener may
# already own the worker, even if it cannot serve a valid status yet.
probe() {
  local body code
  body=$(curl -q --noproxy '*' -fsS --max-time 1 "http://$LISTEN/api/v1/status" 2>/dev/null) || {
    code=$?
    [[ $code == 7 ]] && return 1
    return 2
  }
  [[ $body =~ \"supervisor\"[[:space:]]*:[[:space:]]*\"lumi-rust\" ]] || return 2
  [[ $body =~ \"coreState\"[[:space:]]*:[[:space:]]*\"(running|restarting|stopped|error)\" ]] || return 2
}

stop_child() {
  local pid=$1 i
  [[ -n $pid ]] && kill -TERM "$pid" 2>/dev/null || return 0
  for ((i=0; i<50; i++)); do
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.2
  done
  kill -KILL "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}

# shellcheck disable=SC2329 # invoked by EXIT trap
cleanup() {
  stop_child "$UI_PID"
  stop_child "$DAEMON_PID"
  rmdir "$LOCK" || true
}

ensure_daemon() {
  local i
  if probe; then
    echo "[nexa] 复用现有 daemon: $LISTEN"
    return 0
  elif [[ $? != 1 ]]; then
    echo "[nexa] $LISTEN 状态异常，请检查端口占用和 daemon 日志。" >&2
    return 1
  fi
  cargo build --locked --manifest-path "$DIR/rill/Cargo.toml" --target-dir "$DIR/rill/target" -p lumi-core -p rill || return 1
  if probe; then return 0; elif [[ $? != 1 ]]; then return 1; fi
  "$CORE_BIN" daemon --listen "$LISTEN" --ipc "$IPC" --data-dir "$DATA_DIR" &
  DAEMON_PID=$!
  for ((i=0; i<60; i++)); do
    kill -0 "$DAEMON_PID" 2>/dev/null || break
    if probe; then return 0; fi
    sleep 0.25
  done
  echo "[nexa] daemon 未就绪，请检查上方日志、授权和 $LISTEN 端口。" >&2
  return 1
}

mkdir "$LOCK" 2>/dev/null || { echo "[nexa] 启动器已运行；确认已退出后可移除空锁目录：$LOCK" >&2; exit 1; }
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
nsh --version | grep -Eq '^nsh 0\.10\.' || { echo 'Lumi requires NSH 0.10.x' >&2; exit 1; }
ensure_daemon
cd "$DIR"
if [[ ${1:-} == --web ]]; then
  # The web runtime builds zstd-sys for wasm32; macOS clang/ar can target wasm.
  if [[ "$(uname -s)" == Darwin ]]; then
    : "${CC_wasm32_unknown_unknown:=clang}"
    : "${AR_wasm32_unknown_unknown:=ar}"
    export CC_wasm32_unknown_unknown AR_wasm32_unknown_unknown
  fi
  if command -v rustup >/dev/null 2>&1; then
    rustup target list --installed 2>/dev/null | grep -qx 'wasm32-unknown-unknown' ||
      rustup target add wasm32-unknown-unknown
  fi
  set -- --target web --port "$PORT"
fi
nsh run . "$@" <&0 &
UI_PID=$!
# Never restart a reused daemon, a live but slow daemon, or a failed bootstrap.
while [[ -n $DAEMON_PID ]] && kill -0 "$UI_PID" 2>/dev/null; do
  if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
    wait "$DAEMON_PID" || true
    DAEMON_PID=''
    sleep 1
    if kill -0 "$UI_PID" 2>/dev/null; then
      echo '[nexa] daemon 已退出，尝试恢复一次。' >&2
      if ! ensure_daemon; then
        stop_child "$DAEMON_PID"
        DAEMON_PID=''
      fi
    fi
    break
  fi
  sleep 1
done
result=0
wait "$UI_PID" || result=$?
UI_PID=''
exit "$result"
