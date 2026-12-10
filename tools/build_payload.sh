#!/usr/bin/env bash
# Regenerate app/src/main/assets/dc_payload_core.bin from payload_core.S.
# The asset is committed so a checkout builds without an assembler step.
set -euo pipefail
cd "$(dirname "$0")/.."

NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$NDK" ]; then
  SDK="${ANDROID_SDK_ROOT:-$HOME/AppData/Local/Android/Sdk}"
  for d in "$SDK"/ndk/*; do [ -d "$d" ] && NDK="$d"; done
fi
[ -n "$NDK" ] || { echo "set ANDROID_NDK_HOME to an NDK (r25+)" >&2; exit 1; }

HOST=windows-x86_64
case "$(uname -s)" in
  Linux) HOST=linux-x86_64 ;;
  Darwin) HOST=darwin-x86_64 ;;
esac
TOOL="$NDK/toolchains/llvm/prebuilt/$HOST/bin"

mkdir -p build_tmp
TMPDIR="$PWD/build_tmp" "$TOOL/clang" --target=aarch64-linux-android21 \
    -c -o build_tmp/dc_core.o app/src/main/cpp/payload_core.S
"$TOOL/llvm-objcopy" -O binary --only-section=.text build_tmp/dc_core.o \
    app/src/main/assets/dc_payload_core.bin

TMPDIR="$PWD/build_tmp" "$TOOL/clang" --target=armv7a-linux-androideabi29 -mthumb \
    -c -o build_tmp/dc_core_arm32.o app/src/main/cpp/payload_core_arm32.S
"$TOOL/llvm-objcopy" -O binary --only-section=.text build_tmp/dc_core_arm32.o \
    app/src/main/assets/dc_payload_core_arm32.bin

ls -l app/src/main/assets/dc_payload_core.bin \
      app/src/main/assets/dc_payload_core_arm32.bin
