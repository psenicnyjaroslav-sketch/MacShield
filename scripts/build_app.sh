#!/bin/bash
# Сборка MacShield.app, ZIP и DMG (только на macOS; нужны Xcode или Command Line Tools).
#   scripts/build_app.sh            — универсальная сборка (Apple Silicon + Intel)
# Результат: build/MacShield.app, build/MacShield-<версия>.zip, build/MacShield-<версия>.dmg
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION=$(sed -nE 's/^public let MacShieldVersion = "([^"]+)".*/\1/p' Sources/MacShieldCore/Model.swift)
BUILD=${GITHUB_RUN_NUMBER:-$(date +%Y%m%d%H%M)}
echo "== MacShield $VERSION (сборка $BUILD)"

# универсальная программа: Apple Silicon (arm64) + Intel (x86_64)
for A in arm64 x86_64; do swift build -c release --arch $A --product MacShield; done
BIN=build/MacShield-universal
mkdir -p build
lipo -create -output "$BIN" \
    "$(swift build -c release --arch arm64 --show-bin-path)/MacShield" \
    "$(swift build -c release --arch x86_64 --show-bin-path)/MacShield"
lipo -info "$BIN"

APP=build/MacShield.app
rm -rf "$APP" build/*.zip build/*.dmg
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/MacShield"
sed -e "s/__VERSION__/$VERSION/g" -e "s/__BUILD__/$BUILD/g" Resources/Info.plist > "$APP/Contents/Info.plist"
plutil -lint "$APP/Contents/Info.plist"

if [ -f Resources/AppIcon.png ]; then
    ICONSET=build/AppIcon.iconset
    mkdir -p "$ICONSET"
    for s in 16 32 128 256 512; do
        sips -z $s $s Resources/AppIcon.png --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
        d=$((s * 2))
        sips -z $d $d Resources/AppIcon.png --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
    done
    iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns"
    rm -rf "$ICONSET"
fi

# Подпись ad-hoc: без сертификата Apple. При первом запуске macOS попросит разрешить запуск
# (Настройки → Конфиденциальность и безопасность → «Всё равно открыть»).
codesign --force --deep --sign - "$APP"
codesign --verify --deep --strict --verbose=2 "$APP"

(cd build && ditto -c -k --keepParent MacShield.app "MacShield-$VERSION.zip")

DMG_DIR=build/dmg
mkdir -p "$DMG_DIR"
cp -R "$APP" "$DMG_DIR/"
ln -s /Applications "$DMG_DIR/Программы"
hdiutil create -volname "MacShield $VERSION" -srcfolder "$DMG_DIR" -ov -format UDZO "build/MacShield-$VERSION.dmg" >/dev/null
rm -rf "$DMG_DIR"

rm -f "$BIN"
ls -lh build/
echo "== Готово: build/MacShield-$VERSION.dmg"
