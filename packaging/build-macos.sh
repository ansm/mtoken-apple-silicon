#!/bin/bash
# Maintainer/CI only. End users install the prebuilt DMG.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
[[ "$(uname -s)" == Darwin ]] || { echo "Build requires macOS and the Xcode Command Line Tools."; exit 1; }
PYTHON="${PYTHON:-python3}"
[[ "$("$PYTHON" -c 'import platform; print(platform.machine())')" == arm64 ]] || { echo "Use native ARM64 Python."; exit 1; }
mkdir -p build dist
WORK="$(mktemp -d "$ROOT/build/native.XXXXXXXX")"
MODULE_CACHE="$ROOT/build/module-cache"
APP="$WORK/Sovereign Token Bridge.app"
mkdir -p "$APP/Contents/"{MacOS,Resources,Helpers}
cp packaging/Info.plist "$APP/Contents/Info.plist"
sign_args=(--force --sign -)
if [[ -n "${SIGN_IDENTITY:-}" ]]; then
  sign_args=(--force --sign "$SIGN_IDENTITY" --timestamp --options runtime)
fi
SDK="$(xcrun --sdk macosx --show-sdk-path)"
xcrun swiftc -module-cache-path "$MODULE_CACHE" -swift-version 5 -sdk "$SDK" -target arm64-apple-macos13.0 -O \
  -parse-as-library app/SovereignTokenBridge.swift app/NativeDriver.swift app/TokenInventory.swift app/PDFSigningView.swift -o "$APP/Contents/MacOS/SovereignTokenBridge"
xcrun clang -arch arm64 -mmacosx-version-min=13.0 -O2 -framework PCSC -framework Security -framework CoreFoundation \
  app/probe.c -o "$APP/Contents/MacOS/TokenProbe"
export PYINSTALLER_CONFIG_DIR="$WORK/pyinstaller-cache"
pyi_args=()
if [[ -n "${SIGN_IDENTITY:-}" ]]; then
  pyi_args=(--codesign-identity "$SIGN_IDENTITY" --osx-entitlements-file "$ROOT/packaging/probe-entitlements.plist")
fi
"$PYTHON" -m PyInstaller --noconfirm --onedir --windowed --target-arch arm64 \
  --name PDFSigner --osx-bundle-identifier com.cyreneai.sovereigntokenbridge.signer \
  --collect-data pyhanko --collect-submodules fontTools.ttLib.tables --distpath "$WORK/frozen" --workpath "$WORK/pyinstaller" --specpath "$WORK" \
  ${pyi_args[@]+"${pyi_args[@]}"} app/pdf_signer.py
SIGNER="$APP/Contents/Helpers/PDFSigner.app"
ditto "$WORK/frozen/PDFSigner.app" "$SIGNER"
if [[ -n "${SIGN_IDENTITY:-}" ]]; then
  codesign "${sign_args[@]}" --entitlements packaging/probe-entitlements.plist "$SIGNER"
else
  codesign "${sign_args[@]}" "$SIGNER"
fi
xcrun swift -module-cache-path "$MODULE_CACHE" packaging/icon.swift "$WORK/AppIcon.iconset"
iconutil -c icns "$WORK/AppIcon.iconset" -o "$APP/Contents/Resources/AppIcon.icns"
cp LICENSE THIRD_PARTY_NOTICES.md packaging/OpenSSL-LICENSE.txt "$APP/Contents/Resources/"
"$PYTHON" - "$APP/Contents/Resources/ThirdPartyLicenses" <<'PYLICENSES'
import shutil, sys, sysconfig
from importlib.metadata import distributions
from pathlib import Path
target = Path(sys.argv[1])
target.mkdir()
root = Path(sysconfig.get_path("stdlib"))
for license_file in [root / "LICENSE.txt", root / "LICENSE", root.parent.parent / "LICENSE"]:
    if license_file.is_file():
        shutil.copyfile(license_file, target / "Python-LICENSE.txt")
        break
else:
    raise SystemExit("Python license not found")
for dist in distributions():
    for member in dist.files or ():
        if member.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "AUTHORS")):
            path = Path(dist.locate_file(member))
            if path.is_file() and ".dist-info" in str(member):
                package = target / dist.metadata["Name"]
                package.mkdir(exist_ok=True)
                shutil.copyfile(path, package / member.name)
PYLICENSES
if [[ -n "${SIGN_IDENTITY:-}" ]]; then
  codesign "${sign_args[@]}" --entitlements packaging/probe-entitlements.plist "$APP/Contents/MacOS/TokenProbe"
else
  codesign "${sign_args[@]}" "$APP/Contents/MacOS/TokenProbe"
fi
codesign "${sign_args[@]}" "$APP"
codesign --verify --deep --strict "$APP"
[[ "$(lipo -archs "$APP/Contents/MacOS/SovereignTokenBridge")" == arm64 ]]
[[ "$(lipo -archs "$APP/Contents/MacOS/TokenProbe")" == arm64 ]]
[[ "$(lipo -archs "$SIGNER/Contents/MacOS/PDFSigner")" == arm64 ]]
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
