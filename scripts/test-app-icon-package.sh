#!/bin/bash
set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PACKAGE_SCRIPT="$PROJECT_ROOT/scripts/package-app.sh"
ICON_PATH="$PROJECT_ROOT/assets/app-icon/TunnelScope.icns"
GITIGNORE="$PROJECT_ROOT/.gitignore"

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

[ -s "$ICON_PATH" ] || fail "missing non-empty app icon at assets/app-icon/TunnelScope.icns"

grep -Fxq ".superpowers/" "$GITIGNORE" || fail ".gitignore must contain .superpowers/"

grep -Fq 'TunnelScope.icns' "$PACKAGE_SCRIPT" || fail "package script must copy TunnelScope.icns into Contents/Resources"
grep -Fq '<key>CFBundleIconFile</key>' "$PACKAGE_SCRIPT" || fail "package script must set CFBundleIconFile"
grep -Fq '<string>TunnelScope</string>' "$PACKAGE_SCRIPT" || fail "CFBundleIconFile should reference TunnelScope"

if git -C "$PROJECT_ROOT" ls-files --error-unmatch .superpowers >/dev/null 2>&1; then
  fail ".superpowers is tracked; remove it from the index"
fi

echo "PASS: app icon package metadata and ignore rules are configured"
