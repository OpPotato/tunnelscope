#!/bin/bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="$PROJECT_ROOT/build/TunnelScope.app"
CONTENTS="$APP_DIR/Contents"
MACOS="$CONTENTS/MacOS"
RESOURCES="$CONTENTS/Resources"
APP_ICON="$PROJECT_ROOT/assets/app-icon/TunnelScope.icns"

"$PROJECT_ROOT/scripts/build.sh"
(cd "$PROJECT_ROOT/TunnelScopeApp" && swift build -c release)

rm -rf "$APP_DIR"
mkdir -p "$MACOS" "$RESOURCES/static"
cp "$PROJECT_ROOT/TunnelScopeApp/.build/release/TunnelScope" "$MACOS/TunnelScope"
cp "$PROJECT_ROOT/build/probe-engine" "$RESOURCES/probe-engine"
if [ ! -f "$APP_ICON" ]; then
  echo "Required app icon missing: $APP_ICON" >&2
  exit 1
fi
cp "$APP_ICON" "$RESOURCES/TunnelScope.icns"
if [ ! -f "$PROJECT_ROOT/build/static/test.html" ]; then
  echo "Required static asset missing: $PROJECT_ROOT/build/static/test.html" >&2
  exit 1
fi
cp -R "$PROJECT_ROOT/build/static/." "$RESOURCES/static/"

cat > "$CONTENTS/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key>
  <string>TunnelScope</string>
  <key>CFBundleIdentifier</key>
  <string>dev.tunnelscope.app</string>
  <key>CFBundleName</key>
  <string>TunnelScope</string>
  <key>CFBundleIconFile</key>
  <string>TunnelScope</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>0.1.0</string>
</dict>
</plist>
PLIST

echo "Packaged $APP_DIR"
echo "Codesign example: codesign --force --deep --options runtime --entitlements TunnelScopeApp/TunnelScope.entitlements --sign \"Developer ID Application: NAME\" $APP_DIR"
