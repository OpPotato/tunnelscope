#!/bin/bash
set -e

# Go binary build step
GO_BIN="probe-engine/cmd/server"
BUILD_DIR="build"
GO_OUT="${BUILD_DIR}/probe-engine"

echo "Building Go backend..."
cd probe-engine
go build -o "../${GO_OUT}" ./cmd/server
cd ..

echo "Go backend built at ${GO_OUT}"

# Now test the --run-scan flag
echo "Test: Running standalone scan..."
"./${GO_OUT}" --run-scan > /tmp/tunnelscope-report.json

echo "Report saved to /tmp/tunnelscope-report.json"
cat /tmp/tunnelscope-report.json | python3 -m json.tool || cat /tmp/tunnelscope-report.json

if command -v swift &>/dev/null; then
    echo ""
    echo "Building Swift app..."
    cd TunnelScopeApp
    swift build
    cd ..
    echo "Swift app built successfully."
else
    echo ""
    echo "WARNING: Swift toolchain not found. Skipping Swift build."
    echo "Install Xcode Command Line Tools if you want to build the SwiftUI app."
fi

echo ""
echo "To run the Go scan manually:"
echo "  ./${GO_OUT} --run-scan"
echo "  ./${GO_OUT} --run-scan --output /tmp/report.json"
echo ""
echo "To launch the SwiftUI app (if built):"
echo "  cd TunnelScopeApp && swift run TunnelScope"
