#!/bin/bash
# scripts/build.sh

set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="$PROJECT_ROOT/build"

echo "Building TunnelScope Probe Engine..."

# Build Go binary
mkdir -p "$BUILD_DIR"
cd "$PROJECT_ROOT/probe-engine"
go build -o "$BUILD_DIR/probe-engine" ./cmd/server

# Copy static assets
if [ -d "$PROJECT_ROOT/static" ]; then
    cp -r "$PROJECT_ROOT/static" "$BUILD_DIR/"
fi

# Codesign if identity is available
if command -v codesign >/dev/null 2>&1; then
    SIGNING_IDENTITY="${CODESIGN_IDENTITY:-}"
    if [ -z "$SIGNING_IDENTITY" ]; then
        # Try to find a valid Developer ID
        SIGNING_IDENTITY=$(security find-identity -v -p codesigning "$HOME/Library/Keychains/login.keychain" 2>/dev/null | \
            awk '/Developer ID Application/ { print substr($0, index($0, "") + 2); exit }' | \
            sed -n 's/.*"\(.*\)".*/\1/p' || true)
    fi

    if [ -n "$SIGNING_IDENTITY" ]; then
        echo "Signing with identity: $SIGNING_IDENTITY"
        codesign --force --options runtime --sign "$SIGNING_IDENTITY" "$BUILD_DIR/probe-engine"
    else
        echo "No codesigning identity found; skipping signing."
        echo "Set CODESIGN_IDENTITY to enable."
    fi
else
    echo "codesign not found (not macOS); skipping."
fi

echo "Build complete: $BUILD_DIR/probe-engine"
echo ""
echo "Next steps:"
echo "1. Embed the probe-engine binary in the Xcode app bundle"
echo "2. Build SwiftUI app in Xcode"
echo "3. Sign and notarize"
