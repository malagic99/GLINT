#!/bin/bash
#
# Builds dist/GLINT.app: a standalone macOS app that needs no browser, no
# server and no network. Requires Xcode's command line tools (swiftc) and
# Yubico's libfido2 for security keys:  brew install libfido2
#
#   ./build-mac-app.sh
#
set -euo pipefail
cd "$(dirname "$0")"

APP=dist/GLINT.app
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/web" \
         "$APP/Contents/Frameworks" "$APP/Contents/Resources/licenses"

command -v brew >/dev/null || { echo "Needs Homebrew, for libfido2."; exit 1; }
FIDO=$(brew --prefix libfido2)
CBOR=$(brew --prefix libcbor)
SSL=$(brew --prefix "$(brew deps libfido2 | grep '^openssl@' | head -1)")
[ -f "$FIDO/lib/libfido2.a" ] || { echo "libfido2 missing: brew install libfido2"; exit 1; }

# libfido2 and OpenSSL's libcrypto are linked in statically. libcbor ships
# only as a dylib, so it is copied into the bundle and pointed at there.
CBOR_LIB=$(cd "$CBOR/lib" && ls libcbor.*.*.dylib | sort | head -1)
CBOR_ID=$(otool -D "$CBOR/lib/$CBOR_LIB" | tail -1)

# The app can only run where every library in it can. Homebrew's bottles are
# built per major macOS release (a "macOS 27" bottle serves every 27.x), but
# stamped with the exact point release of the machine that built them — so
# the minimum is the newest library's MAJOR version. Building the libraries
# from source with MACOSX_DEPLOYMENT_TARGET set is the way to go lower.
minos() { otool -l "$@" 2>/dev/null | awk '/minos/ {print $2}'; }
MIN_MAJOR=$( { echo 12; minos "$FIDO/lib/libfido2.a"; minos "$SSL/lib/libcrypto.a"; minos "$CBOR/lib/$CBOR_LIB"; } \
  | cut -d. -f1 | sort -n | tail -1)
MIN_MACOS="$MIN_MAJOR.0"
echo "Minimum macOS: $MIN_MACOS (set by the bundled libraries)"

echo "Compiling..."
swiftc -O -target "$(uname -m)-apple-macos$MIN_MACOS" \
  -import-objc-header mac/fido-bridge.h -Xcc -I"$FIDO/include" -Xcc -I"$SSL/include" -Xcc -I"$CBOR/include" \
  -framework Cocoa -framework WebKit -framework IOKit -framework CoreFoundation \
  "$FIDO/lib/libfido2.a" "$SSL/lib/libcrypto.a" "$CBOR/lib/$CBOR_LIB" -lz \
  mac/GLINT.swift mac/SecurityKey.swift -o "$APP/Contents/MacOS/GLINT"

cp "$CBOR/lib/$CBOR_LIB" "$APP/Contents/Frameworks/"
chmod u+w "$APP/Contents/Frameworks/$CBOR_LIB"
install_name_tool -id "@rpath/$CBOR_LIB" "$APP/Contents/Frameworks/$CBOR_LIB"
install_name_tool -change "$CBOR_ID" "@rpath/$CBOR_LIB" "$APP/Contents/MacOS/GLINT"
install_name_tool -add_rpath "@executable_path/../Frameworks" "$APP/Contents/MacOS/GLINT"

# Their licences travel with them.
cp "$FIDO/LICENSE" "$APP/Contents/Resources/licenses/libfido2.txt" 2>/dev/null || true
cp "$CBOR/LICENSE.md" "$APP/Contents/Resources/licenses/libcbor.txt" 2>/dev/null || true
cp "$SSL/LICENSE.txt" "$APP/Contents/Resources/licenses/openssl.txt" 2>/dev/null || true

# Nothing may still point into Homebrew, or the app breaks on other Macs.
if otool -L "$APP/Contents/MacOS/GLINT" "$APP/Contents/Frameworks/"*.dylib | grep -q /opt/homebrew; then
  echo "A library still points into Homebrew:"; otool -L "$APP/Contents/MacOS/GLINT"; exit 1
fi

cp mac/Info.plist "$APP/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :LSMinimumSystemVersion $MIN_MACOS" "$APP/Contents/Info.plist"

# The web app itself. Tests, launcher and service worker are not needed.
cp index.html conceal.html selftest.html app.css conceal.css selftest.css icon.svg \
   app.js glint.js container.js crypto.js scrypt-worker.js shamir.js passphrase.js \
   qrcode.js webauthn.js conceal.js selftest.js sw-register.js \
   "$APP/Contents/Resources/web/"

# App icon from icon.svg (Quick Look renders SVG; iconutil packs the sizes).
TMP=$(mktemp -d)
if qlmanage -t -s 1024 -o "$TMP" icon.svg >/dev/null 2>&1 && [ -f "$TMP/icon.svg.png" ]; then
  SET="$TMP/GLINT.iconset"; mkdir "$SET"
  for s in 16 32 128 256 512; do
    sips -z $s $s "$TMP/icon.svg.png" --out "$SET/icon_${s}x${s}.png" >/dev/null
    sips -z $((s*2)) $((s*2)) "$TMP/icon.svg.png" --out "$SET/icon_${s}x${s}@2x.png" >/dev/null
  done
  iconutil -c icns "$SET" -o "$APP/Contents/Resources/GLINT.icns"
else
  echo "(No icon: Quick Look could not render icon.svg — the app still works.)"
fi
rm -rf "$TMP"

# Ad-hoc signature: required to run on Apple silicon. Not notarised, so the
# first launch on another Mac needs right-click > Open.
codesign --force --deep --sign - "$APP"

echo "Built $APP"
