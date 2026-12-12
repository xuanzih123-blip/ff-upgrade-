#!/usr/bin/env bash
# inject.sh <ipa-da-giai-ma> <libffupgrade.dylib> [out.ipa]
#
# Nhung gi can tren mac:
#   brew install ldid  +  optool (hoac insert_dylib)
#   ipa PHAI da giai ma FairPlay, neu khong binary van la ban ma hoa -> crash.
set -euo pipefail

IPA="${1:?usage: inject.sh <ipa> <dylib> [out.ipa]}"
DYLIB="${2:?thieu dylib}"
OUT="${3:-${IPA%.ipa}-modded.ipa}"

[ -f "$IPA" ] || { echo "khong thay $IPA"; exit 1; }
[ -f "$DYLIB" ] || { echo "khong thay $DYLIB"; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
unzip -q "$IPA" -d "$WORK"

APP="$(find "$WORK/Payload" -maxdepth 1 -name '*.app' | head -1)"
[ -n "$APP" ] || { echo "khong thay .app trong Payload"; exit 1; }
BIN="$APP/$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$APP/Info.plist")"
echo "app: $APP"
echo "bin: $BIN"

cp "$DYLIB" "$APP/libffupgrade.dylib"

if command -v optool >/dev/null 2>&1; then
    optool install -c load -p @executable_path/libffupgrade.dylib -t "$BIN"
elif command -v insert_dylib >/dev/null 2>&1; then
    insert_dylib --inplace --codesign - @executable_path/libffupgrade.dylib "$BIN"
else
    echo "can optool hoac insert_dylib: brew install optool"
    exit 1
fi

# ky lai theo thu tu: dylib -> app, roi binary chinh
find "$APP" -name '*.dylib' -print0 | xargs -0 -n1 -I{} codesign -f -s - --timestamp=none "{}" 2>/dev/null || true
codesign -f -s - --timestamp=none "$APP" 2>/dev/null || true

if [ -f entitlements.plist ]; then
    ldid -Sentitlements.plist "$BIN"
else
    ldid -S "$BIN"
fi

(cd "$WORK" && zip -qry "$OUT" Payload)
echo "ok: $OUT"
echo "cai bang TrollStore (hoac sideload) roi mo app."
