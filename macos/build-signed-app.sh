#!/usr/bin/env bash
set -euo pipefail

# Build and Developer-ID-sign a minimal WSGC.app launcher bundle for macOS TCC stability.
# Usage: ./macos/build-signed-app.sh "<Developer ID Application: ...>" [output_dir]

IDENTITY="${1:?Usage: $0 '<Developer ID Application: ...>' [output_dir]}"
OUT_DIR="${2:-./target/macos}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_DIR="${OUT_DIR}/WSGC.app"

rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS"

clang -O2 -Wall -Wextra -Werror \
  -arch arm64 \
  -mmacosx-version-min=14.0 \
  "$SCRIPT_DIR/wsgc-launcher/main.c" \
  -o "$APP_DIR/Contents/MacOS/wsgc-launcher"

cp "$SCRIPT_DIR/wsgc-launcher/Info.plist" "$APP_DIR/Contents/Info.plist"
chmod 0755 "$APP_DIR/Contents/MacOS/wsgc-launcher"
chmod 0644 "$APP_DIR/Contents/Info.plist"

codesign \
  --force \
  --deep \
  --options runtime \
  --timestamp \
  --identifier io.github.xuio.wsgc \
  --sign "$IDENTITY" \
  "$APP_DIR"

codesign --verify --deep --strict --verbose=2 "$APP_DIR"
echo "=== Designated Requirement ==="
codesign -d -r - "$APP_DIR"
echo "Built & signed: $APP_DIR"
