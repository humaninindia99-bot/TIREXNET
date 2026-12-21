#!/usr/bin/env bash
# make-app.sh <publish-dir> <output.app> <version>
# Wraps a published .NET folder into a macOS application bundle (icon generated from the PNG with sips + iconutil).
set -euo pipefail
src="$1"; app="$2"; ver="${3:-1.0.0}"
png="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../../src/TIREXNET.Desktop/Assets/tirexnet.png"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp -R "$src"/. "$app/Contents/MacOS/"
chmod +x "$app/Contents/MacOS/TIREXNET" "$app/Contents/MacOS/engines/xray/xray"

iconset="$(mktemp -d)/tirexnet.iconset"
mkdir -p "$iconset"
for s in 16 32 128 256 512; do
  sips -z $s $s "$png" --out "$iconset/icon_${s}x${s}.png" >/dev/null
  d=$((s*2))
  sips -z $d $d "$png" --out "$iconset/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$app/Contents/Resources/tirexnet.icns"

cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>TIREXNET</string>
  <key>CFBundleDisplayName</key><string>TIREXNET</string>
  <key>CFBundleIdentifier</key><string>app.tirexnet.desktop</string>
  <key>CFBundleVersion</key><string>${ver}</string>
  <key>CFBundleShortVersionString</key><string>${ver}</string>
  <key>CFBundleExecutable</key><string>TIREXNET</string>
  <key>CFBundleIconFile</key><string>tirexnet</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST
echo "Created $app"
