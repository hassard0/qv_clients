#!/usr/bin/env bash
# Build the universal macOS app bundle and zip it. Run from the connector directory on a Mac.
set -euo pipefail
cd "$(dirname "$0")"
export MACOSX_DEPLOYMENT_TARGET=11.0
for t in aarch64-apple-darwin x86_64-apple-darwin; do
  cargo build --release --features custom-protocol --target "$t"
done
APP="dist/Quantum Ready Connector.app"
rm -rf dist
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
lipo -create -output "$APP/Contents/MacOS/quantum-ready-connector" \
  target/aarch64-apple-darwin/release/quantum-ready-connector target/x86_64-apple-darwin/release/quantum-ready-connector
SET="$(mktemp -d)/icon.iconset"
mkdir -p "$SET"
for s in 16 32 128 256 512; do
  sips -z "$s" "$s" icons/icon.png --out "$SET/icon_${s}x${s}.png" >/dev/null
  d=$((s * 2))
  if [ "$d" -le 512 ]; then sips -z "$d" "$d" icons/icon.png --out "$SET/icon_${s}x${s}@2x.png" >/dev/null; fi
done
iconutil -c icns "$SET" -o "$APP/Contents/Resources/icon.icns"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Quantum Ready Connector</string>
<key>CFBundleDisplayName</key><string>Quantum Ready Connector</string>
<key>CFBundleIdentifier</key><string>com.sectigo.quantumready.connector</string>
<key>CFBundleExecutable</key><string>quantum-ready-connector</string>
<key>CFBundleIconFile</key><string>icon</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>1.0.0</string>
<key>CFBundleVersion</key><string>1.0.0</string>
<key>LSMinimumSystemVersion</key><string>11.0</string>
<key>NSHighResolutionCapable</key><true/>
<key>NSLocalNetworkUsageDescription</key><string>The connector reaches TLS services on your network so the Quantum Ready page can check their key exchange.</string>
</dict></plist>
PLIST
codesign --force --deep -s - "$APP"
(cd dist && ditto -c -k --keepParent "Quantum Ready Connector.app" QuantumReadyConnector-mac.zip)
ls -la dist/QuantumReadyConnector-mac.zip
