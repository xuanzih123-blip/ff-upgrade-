#!/usr/bin/env bash
# build_cross.sh - build libffupgrade.dylib tren may KHONG phai macOS
# (Linux / WSL / MSYS2) bang clang + ld64.lld + iPhoneOS SDK.
#
# Yeu cau:
#   - clang++ >= 15  (co ho tro -target arm64-apple-ios)  + ld64.lld
#   - iPhoneOS SDK (vi du theos/sdks -> iPhoneOS16.5.sdk), ~1.5 GB giai nen
#   - dia trong >= 3 GB
#
# Dung:
#   SDK=/opt/sdks/iPhoneOS16.5.sdk ./build_cross.sh
#   CC=clang++ LD=ld64.lld SDK=... ./build_cross.sh
set -euo pipefail
cd "$(dirname "$0")"

CC="${CC:-clang++}"
SDK="${SDK:?dat SDK=/duong/dan/iPhoneOSXX.sdk}"
OUT="${OUT:-libffupgrade.dylib}"
LIB="${LIB:-bypass.a}"
MIN="${MIN:-14.0}"

[ -f "$LIB" ] || { echo "thieu $LIB"; exit 1; }
[ -d "$SDK" ] || { echo "SDK khong ton tai: $SDK"; exit 1; }
command -v "$CC" >/dev/null || { echo "khong thay $CC (apt install clang lld)"; exit 1; }

echo "cc  : $($CC --version | head -1)"
echo "sdk : $SDK"
echo "out : $OUT"

"$CC" -x objective-c++ -std=c++17 -fobjc-arc -O2 \
  -target arm64-apple-ios"$MIN" \
  -isysroot "$SDK" \
  -fuse-ld=lld \
  -dynamiclib -o "$OUT" upgrade.mm \
  -Wl,-platform_version,ios,"$MIN",16.5 \
  -Wl,-force_load,"$LIB" \
  -Wl,-undefined,dynamic_lookup \
  -Wl,-install_name,@rpath/libffupgrade.dylib \
  -framework Foundation -framework UIKit -framework Security -framework Network -lz

echo "ok: $OUT"
echo "kiem tra:"
echo "  llvm-nm -u $OUT | grep -E 'StaticInlineHookFunction2|Zexis'"
echo "  llvm-otool -L $OUT   # hoac: llvm-objdump --macho --dylibs-used $OUT"
