#!/bin/bash
# Maintainer/CI only. End users install the prebuilt DMG.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
[[ "$(uname -s)" == Darwin ]] || { echo "Build requires macOS and the Xcode Command Line Tools."; exit 1; }
python=("${PYTHON:-python3}")
if [[ "$(uname -m)" == arm64 ]]; then
  python=(/usr/bin/arch -x86_64 "${python[@]}")
fi
if [[ "$("${python[@]}" -c 'import platform; print(platform.machine())')" != x86_64 ]]; then
  echo "Use Intel or universal2 Python. On Apple Silicon, install Rosetta first."; exit 1
fi
"${python[@]}" -m PyInstaller --version
rm -rf build dist
mkdir -p build dist
export PYINSTALLER_CONFIG_DIR="$ROOT/build/pyinstaller-cache"
MODULE_CACHE="$ROOT/build/module-cache"
APP="$ROOT/build/Sovereign Token Bridge.app"
mkdir -p "$APP/Contents/"{MacOS,Frameworks,Resources,Helpers}
cp packaging/Info.plist "$APP/Contents/Info.plist"
sign_args=(--force --sign -)
pyi_args=()
if [[ -n "${SIGN_IDENTITY:-}" ]]; then
  sign_args=(--force --sign "$SIGN_IDENTITY" --timestamp --options runtime)
  pyi_args=(--codesign-identity "$SIGN_IDENTITY" --osx-entitlements-file "$ROOT/packaging/worker-entitlements.plist")
fi
# Swift GUI and diagnostic executable are ARM64 ONLY. The PKCS#11 module is
# universal because Acrobat may load it from an Intel helper process.
SDK="$(xcrun --sdk macosx --show-sdk-path)"
xcrun swiftc -module-cache-path "$MODULE_CACHE" -swift-version 5 -sdk "$SDK" -target arm64-apple-macos13.0 -O \
  -parse-as-library app/SovereignTokenBridge.swift -o "$APP/Contents/MacOS/SovereignTokenBridge"
xcrun clang -arch arm64 -mmacosx-version-min=13.0 -O2 -framework PCSC \
  bridge/probe.c -o "$APP/Contents/MacOS/TokenProbe"
xcrun clang -arch arm64 -arch x86_64 -mmacosx-version-min=13.0 -dynamiclib \
  -O2 -pthread -fPIC -install_name @rpath/libSovereignTokenPKCS11.dylib \
  bridge/proxy.c -o "$APP/Contents/Frameworks/libSovereignTokenPKCS11.dylib"
# Frozen Intel worker includes its own runtime, so the user never installs Python.
# Windowed onedir creates a proper nested app with Frameworks/Resources layout.
MACOSX_DEPLOYMENT_TARGET=13.0 "${python[@]}" -m PyInstaller --noconfirm --clean --onedir --windowed \
  --target-arch x86_64 --name TokenWorker --osx-bundle-identifier com.cyreneai.sovereigntokenbridge.worker \
  --distpath "$ROOT/build/frozen" --workpath "$ROOT/build/pyinstaller" --specpath "$ROOT/build" \
  --paths "$ROOT/bridge" --hidden-import import_driver ${pyi_args[@]+"${pyi_args[@]}"} "$ROOT/bridge/server.py"
WORKER="$APP/Contents/Helpers/TokenWorker.app"
ditto "$ROOT/build/frozen/TokenWorker.app" "$WORKER"
/usr/libexec/PlistBuddy -c "Add :LSUIElement bool true" "$WORKER/Contents/Info.plist" || \
  /usr/libexec/PlistBuddy -c "Set :LSUIElement true" "$WORKER/Contents/Info.plist"
# Preserve PyInstaller's already signed internal binaries. Sign changed bundle from inside out.
if [[ -n "${SIGN_IDENTITY:-}" ]]; then
  codesign "${sign_args[@]}" --entitlements packaging/worker-entitlements.plist "$WORKER"
else
  codesign "${sign_args[@]}" "$WORKER"
fi
xcrun swift -module-cache-path "$MODULE_CACHE" packaging/icon.swift "$ROOT/build/AppIcon.iconset"
iconutil -c icns "$ROOT/build/AppIcon.iconset" -o "$APP/Contents/Resources/AppIcon.icns"
cp LICENSE THIRD_PARTY_NOTICES.md packaging/OpenSSL-LICENSE.txt "$APP/Contents/Resources/"
# Include upstream Python license from the interpreter used to freeze the worker.
"${python[@]}" - <<'PY'
import pathlib, sysconfig, shutil, PyInstaller
root=pathlib.Path(sysconfig.get_path("stdlib"))
for p in [root/"LICENSE.txt", root/"LICENSE", root.parent.parent/"LICENSE"]:
    if p.exists(): shutil.copy(p,"build/Sovereign Token Bridge.app/Contents/Resources/Python-LICENSE.txt"); break
else:
    raise SystemExit("Python license not found; provide it before distribution")
# Preserve installed distribution notices without downloading them at runtime.
from importlib.metadata import distribution
dist=distribution("pyinstaller")
for member in dist.files or []:
    if member.name.upper() in ("COPYING.TXT","COPYING","LICENSE","LICENSE.TXT"):
        file=pathlib.Path(dist.locate_file(member))
        if file.is_file():
            shutil.copy(file,"build/Sovereign Token Bridge.app/Contents/Resources/PyInstaller-"+member.name)

PY
codesign "${sign_args[@]}" "$APP/Contents/MacOS/TokenProbe"
codesign "${sign_args[@]}" "$APP/Contents/Frameworks/libSovereignTokenPKCS11.dylib"
codesign "${sign_args[@]}" "$APP"
codesign --verify --deep --strict "$APP"
[[ "$(lipo -archs "$APP/Contents/MacOS/SovereignTokenBridge")" == arm64 ]]
lipo "$APP/Contents/Frameworks/libSovereignTokenPKCS11.dylib" -verify_arch arm64 x86_64
[[ "$(lipo -archs "$WORKER/Contents/MacOS/TokenWorker")" == x86_64 ]]
"$WORKER/Contents/MacOS/TokenWorker" --rosetta-probe | grep 'ROSETTA OK'
STAGE="$ROOT/build/dmg"
mkdir "$STAGE"
ditto "$APP" "$STAGE/Sovereign Token Bridge.app"
ln -s /Applications "$STAGE/Applications"
VERSION="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' packaging/Info.plist)"
DMG="$ROOT/dist/Sovereign-Token-Bridge-$VERSION-arm64.dmg"
hdiutil create -volname "Sovereign Token Bridge" -srcfolder "$STAGE" -fs HFS+ -format UDZO "$DMG"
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
