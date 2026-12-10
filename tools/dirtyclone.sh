#!/usr/bin/env bash
# Connect to the shell-domain listener left by the app.
# The app restores libbase automatically after the relay is live, so the
# init-domain dcshell client must not be run afterward: it executes from the
# transient page and can reboot the device. The loopback listener is the
# supported post-restore shell path.
#   tools/dirtyclone.sh                 interactive (default device)
#   tools/dirtyclone.sh SERIAL          interactive on a specific device
#   tools/dirtyclone.sh SERIAL 'id'     one command on a specific device
set -euo pipefail
cd "$(dirname "$0")/.."
# Git Bash on Windows rewrites /data/... into C:/Program Files/...
export MSYS2_ARG_CONV_EXCL="*"
export MSYS_NO_PATHCONV=1

ADB=(adb)
if [ "$#" -ge 1 ] && [ -n "$1" ] && adb -s "$1" get-state >/dev/null 2>&1; then
  ADB=(adb -s "$1")
  shift
fi

if [ "$#" -ge 1 ]; then
  printf '%s\n' "$*" | exec "${ADB[@]}" shell toybox nc 127.0.0.1 31337
fi
exec "${ADB[@]}" shell toybox nc 127.0.0.1 31337
