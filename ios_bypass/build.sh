#!/usr/bin/env bash
# Build libffupgrade.dylib tu upgrade.mm + bypass.a
# Chay tren macOS co Xcode command line tools (clang + iPhoneOS SDK).
#
#   ./build.sh                     # mac dinh: arm64, iOS 14.0
#   ARCH=arm64e ./build.sh         # neu device la arm64e
#   LIB=/path/bypass.a ./build.sh  # archive o cho khac
set -euo pipefail
cd "$(dirname "$0")"

SDK="${SDK:-$(xcrun --sdk iphoneos --show-sdk-path)}"
ARCH="${ARCH:-arm64}"
MIN="${MIN:-14.0}"
OUT="${OUT:-libffupgrade.dylib}"
LIB="${LIB:-bypass.a}"

[ -f "$LIB" ] || { echo "thieu $LIB - copy bypass.a vao $(pwd)"; exit 1; }

# -force_load: archive khong duoc tham chieu tu ngoai (constructor nam trong .o),
# nen phai ep linker keo toan bo object vao.
# -undefined dynamic_lookup: MTLS*/Network symbol chi co tren may that.
clang++ -x objective-c++ -std=c++17 -fobjc-arc -O2 -Wall \
  -arch "$ARCH" -miphoneos-version-min="$MIN" -isysroot "$SDK" \
  -dynamiclib -o "$OUT" upgrade.mm \
  -Wl,-force_load,"$LIB" \
  -Wl,-undefined,dynamic_lookup \
  -Wl,-install_name,@rpath/libffupgrade.dylib \
  -framework Foundation -framework UIKit -framework Security -framework Network -lz

codesign -f -s - "$OUT" 2>/dev/null || true
echo "ok: $OUT ($(stat -f%z "$OUT") bytes, $ARCH)"
