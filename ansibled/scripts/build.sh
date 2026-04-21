#!/bin/bash
# Cross-compile ansibled for all supported platforms
set -e

VERSION=${1:-"0.1.0-dev"}
LDFLAGS="-s -w -X main.version=$VERSION -X main.GitCommit=$(git rev-parse --short HEAD 2>/dev/null || echo unknown) -X main.BuildDate=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
BINARY="ansibled"
DIST_DIR="dist"

rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"

echo "Building ansibled v$VERSION..."
echo ""

# Linux amd64
echo "  -> linux/amd64"
GOOS=linux GOARCH=amd64 go build -ldflags "$LDFLAGS" -o "$DIST_DIR/$BINARY-linux-amd64" .

# Linux arm64
echo "  -> linux/arm64"
GOOS=linux GOARCH=arm64 go build -ldflags "$LDFLAGS" -o "$DIST_DIR/$BINARY-linux-arm64" .

# Linux arm (32-bit, for IoT/embedded)
echo "  -> linux/arm"
GOOS=linux GOARCH=arm GOARM=7 go build -ldflags "$LDFLAGS" -o "$DIST_DIR/$BINARY-linux-arm" .

# Windows amd64
echo "  -> windows/amd64"
GOOS=windows GOARCH=amd64 go build -ldflags "$LDFLAGS" -o "$DIST_DIR/$BINARY-windows-amd64.exe" .

# macOS amd64
echo "  -> darwin/amd64"
GOOS=darwin GOARCH=amd64 go build -ldflags "$LDFLAGS" -o "$DIST_DIR/$BINARY-darwin-amd64" .

# macOS arm64 (Apple Silicon)
echo "  -> darwin/arm64"
GOOS=darwin GOARCH=arm64 go build -ldflags "$LDFLAGS" -o "$DIST_DIR/$BINARY-darwin-arm64" .

echo ""
echo "Build complete. Artifacts:"
ls -lh "$DIST_DIR/"
