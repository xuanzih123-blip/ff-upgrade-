#!/usr/bin/env bash
# Build libffupgrade.dylib tu upgrade.mm (+ bypass.a neu co).
# Chay tren macOS co Xcode command line tools.
#
#   ./build.sh                     # mac dinh: co archive, arm64, iOS 14.0
#   LIB=none ./build.sh            # KHONG archive (build chan doan)
#   ARCH=arm64e ./build.sh
#   LIB=/path/bypass.a OUT=x.dylib ./build.sh
#
# Luu y: bash 3.2 cua macOS + `set -u` khong chiu duoc mang rong, nen dung
# bien chuoi thay vi mang (EXTRA/LINKLIB).
set -euo pipefail
cd "$(dirname "$0")"

SDK="${SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
ARCH="${ARCH:-arm64}"
MIN="${MIN:-14.0}"
LIB="${LIB:-bypass.a}"
OUT="${OUT:-libffupgrade.dylib}"

EXTRA=""
LINKLIB=""
if [ "$LIB" = "none" ]; then
    echo "== build KHONG archive (stub hooker, chi log) =="
    EXTRA="-DUP_NO_ARCHIVE"
else
    [ -f "$LIB" ] || { echo "thieu $LIB - hoac dung LIB=none"; exit 1; }
    # -force_load: archive khong duoc tham chieu tu ngoai (ctor nam trong .o),
    # khong ep thi linker bo toan bo.
    LINKLIB="-Wl,-force_load,$LIB"
fi

echo "cc=$ARCH min=$MIN lib=$LIB out=$OUT sdk=$SDK"

# shellcheck disable=SC2086
clang++ -x objective-c++ -std=c++17 -fobjc-arc -O2 -Wall \
  -arch "$ARCH" -miphoneos-version-min="$MIN" -isysroot "$SDK" \
  $EXTRA \
  -dynamiclib -o "$OUT" upgrade.mm \
  $LINKLIB \
  -Wl,-undefined,dynamic_lookup \
  -Wl,-install_name,@rpath/libffupgrade.dylib \
  -framework Foundation -framework UIKit -framework Security -framework Network -lz

codesign -f -s - "$OUT" 2>/dev/null || true
echo "ok: $OUT ($(stat -f%z "$OUT") bytes, $ARCH, lib=$LIB)"
