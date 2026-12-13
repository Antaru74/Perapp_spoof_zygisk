#!/usr/bin/env bash
# Build semua ABI lalu paketkan modul Magisk/KernelSU: build/PerAppSpoof-Zygisk.zip
# Butuh: Android NDK (r25+), cmake, zip. Set ANDROID_NDK_HOME ke folder NDK.
set -euo pipefail
NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
[ -n "$NDK" ] && [ -d "$NDK" ] || { echo "Set ANDROID_NDK_HOME ke folder Android NDK"; exit 1; }
ROOT="$(cd "$(dirname "$0")" && pwd)"
STAGE="$ROOT/build/stage"
rm -rf "$STAGE"; mkdir -p "$STAGE/zygisk"

for ABI in arm64-v8a armeabi-v7a x86_64 x86; do
  cmake -S "$ROOT" -B "$ROOT/build/$ABI" \
    -DCMAKE_TOOLCHAIN_FILE="$NDK/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI="$ABI" -DANDROID_PLATFORM=android-26 -DANDROID_STL=c++_static \
    -DCMAKE_BUILD_TYPE=Release
  cmake --build "$ROOT/build/$ABI" -j"$(nproc)"
  cp "$ROOT/build/$ABI/libperapp_spoof.so" "$STAGE/zygisk/$ABI.so"
done

cp -r "$ROOT/module/." "$STAGE/"
rm -f "$ROOT/build/PerAppSpoof-Zygisk.zip"
(cd "$STAGE" && zip -r9q "$ROOT/build/PerAppSpoof-Zygisk.zip" .)
echo "Selesai: $ROOT/build/PerAppSpoof-Zygisk.zip"
