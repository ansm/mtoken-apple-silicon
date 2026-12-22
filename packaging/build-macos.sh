#!/bin/bash
# Maintainer/CI only. End users install the prebuilt DMG.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
[[ "$(uname -s)" == Darwin ]] || { echo "Build requires macOS and the Xcode Command Line Tools."; exit 1; }
mkdir -p build dist
WORK="$(mktemp -d "$ROOT/build/native.XXXXXXXX")"
MODULE_CACHE="$ROOT/build/module-cache"
APP="$WORK/Sovereign Token Bridge.app"
mkdir -p "$APP/Contents/"{MacOS,Resources}
cp packaging/Info.plist "$APP/Contents/Info.plist"
sign_args=(--force --sign -)
if [[ -n "${SIGN_IDENTITY:-}" ]]; then
  sign_args=(--force --sign "$SIGN_IDENTITY" --timestamp --options runtime)
fi
SDK="$(xcrun --sdk macosx --show-sdk-path)"
xcrun swiftc -module-cache-path "$MODULE_CACHE" -swift-version 5 -sdk "$SDK" -target arm64-apple-macos13.0 -O \
  -parse-as-library app/SovereignTokenBridge.swift app/NativeDriver.swift -o "$APP/Contents/MacOS/SovereignTokenBridge"
xcrun clang -arch arm64 -mmacosx-version-min=13.0 -O2 -framework PCSC -framework Security -framework CoreFoundation \
  app/probe.c -o "$APP/Contents/MacOS/TokenProbe"
xcrun swift -module-cache-path "$MODULE_CACHE" packaging/icon.swift "$WORK/AppIcon.iconset"
iconutil -c icns "$WORK/AppIcon.iconset" -o "$APP/Contents/Resources/AppIcon.icns"
cp LICENSE THIRD_PARTY_NOTICES.md "$APP/Contents/Resources/"
if [[ -n "${SIGN_IDENTITY:-}" ]]; then
  codesign "${sign_args[@]}" --entitlements packaging/probe-entitlements.plist "$APP/Contents/MacOS/TokenProbe"
else
  codesign "${sign_args[@]}" "$APP/Contents/MacOS/TokenProbe"
fi
codesign "${sign_args[@]}" "$APP"
codesign --verify --deep --strict "$APP"
[[ "$(lipo -archs "$APP/Contents/MacOS/SovereignTokenBridge")" == arm64 ]]
[[ "$(lipo -archs "$APP/Contents/MacOS/TokenProbe")" == arm64 ]]
STAGE="$WORK/dmg"
mkdir "$STAGE"
ditto "$APP" "$STAGE/Sovereign Token Bridge.app"
ln -s /Applications "$STAGE/Applications"
VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' packaging/Info.plist)"
DMG="$ROOT/dist/Sovereign-Token-Bridge-$VERSION-arm64.dmg"
hdiutil create -ov -volname "Sovereign Token Bridge" -srcfolder "$STAGE" -fs HFS+ -format UDZO "$DMG"
if [[ -n "${SIGN_IDENTITY:-}" ]]; then
  codesign --force --sign "$SIGN_IDENTITY" --timestamp "$DMG"
fi
if [[ -n "${NOTARY_PROFILE:-}" ]]; then
  [[ -n "${SIGN_IDENTITY:-}" ]] || { echo "Notarization requires Developer ID."; exit 1; }
  notary_args=(--keychain-profile "$NOTARY_PROFILE")
  if [[ -n "${NOTARY_KEYCHAIN:-}" ]]; then notary_args+=(--keychain "$NOTARY_KEYCHAIN"); fi
  xcrun notarytool submit "$DMG" "${notary_args[@]}" --wait
  xcrun stapler staple "$DMG"
  xcrun stapler validate "$DMG"
  spctl -a -t open --context context:primary-signature -v "$DMG"
fi
(cd "$ROOT/dist" && shasum -a 256 "${DMG##*/}") > "$DMG.sha256"
echo "Built: $DMG"
