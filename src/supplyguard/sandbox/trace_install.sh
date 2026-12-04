#!/bin/sh
# Install one package under strace and save the system-call trace.
#   trace_install.sh <package-file-name> <pypi|npm>
# PKG_DIR / OUT_DIR / WORK_DIR default to the container mount points.
set -u
PKG_DIR="${PKG_DIR:-/pkg}"
OUT_DIR="${OUT_DIR:-/out}"
WORK_DIR="${WORK_DIR:-/tmp}"
TIMEOUT="${SANDBOX_TIMEOUT:-120}"
PKG="$PKG_DIR/$1"
ECO="${2:-pypi}"
TRACE="-f -qq -s 256 -e trace=execve,connect,openat -o $OUT_DIR/trace.log"

if [ "$ECO" = "npm" ]; then
  mkdir -p "$WORK_DIR/npmpkg"
  tar -xzf "$PKG" -C "$WORK_DIR/npmpkg"
  PJ=$(find "$WORK_DIR/npmpkg" -maxdepth 2 -name package.json | head -n 1)
  cd "$(dirname "$PJ")" || exit 2
  # npm runs these lifecycle scripts automatically during `npm install`.
  timeout "$TIMEOUT" strace $TRACE sh -c 'for s in preinstall install postinstall; do npm run --if-present "$s"; done' \
    > "$OUT_DIR/output.log" 2>&1
else
  timeout "$TIMEOUT" strace $TRACE python -m pip install --no-deps --no-build-isolation --no-index \
    --target "$WORK_DIR/target" "$PKG" > "$OUT_DIR/output.log" 2>&1
fi
echo $? > "$OUT_DIR/exit_code"
