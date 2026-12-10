#!/usr/bin/env bash
# Build the adb-side relay client (runs as uid 2000/shell, talks to @dfi_init).
set -euo pipefail
cd "$(dirname "$0")/.."

NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$NDK" ]; then
  SDK="${ANDROID_SDK_ROOT:-$HOME/AppData/Local/Android/Sdk}"
  for d in "$SDK"/ndk/*; do [ -d "$d" ] && NDK="$d"; done
fi
[ -n "$NDK" ] || { echo "set ANDROID_NDK_HOME" >&2; exit 1; }
HOST=windows-x86_64
case "$(uname -s)" in
  Linux) HOST=linux-x86_64 ;;
  Darwin) HOST=darwin-x86_64 ;;
esac
CC="$NDK/toolchains/llvm/prebuilt/$HOST/bin/clang"

mkdir -p build_tmp
TMPDIR="$PWD/build_tmp" "$CC" --target=aarch64-linux-android21 -fPIE -pie -O2 \
    -o client/dcshell client/dcclient.c
ls -l client/dcshell
