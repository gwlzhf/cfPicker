#!/bin/bash
# 构建 CF 优选节点 Mac 应用，产出可双击运行的 .app
#
# 用法:
#   ./build.sh            # 构建到 dist/CFIPPicker.app
#   ./build.sh --open     # 构建后自动打开应用
#   ./build.sh --run      # 用 swift run 直接跑（开发调试，无 .app 外壳）
set -euo pipefail
cd "$(dirname "$0")"

APP_NAME="CFIPPicker"
BIN_NAME="CFIPPicker"
APP_DIR="dist/${APP_NAME}.app"

if [[ "${1:-}" == "--run" ]]; then
    swift run
    exit 0
fi

echo "==> swift build -c release ..."
swift build -c release

rm -rf "$APP_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"

cp ".build/release/${BIN_NAME}" "$APP_DIR/Contents/MacOS/${APP_NAME}"

cat > "$APP_DIR/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>CFIPPicker</string>
    <key>CFBundleDisplayName</key>
    <string>CF 优选节点</string>
    <key>CFBundleIdentifier</key>
    <string>local.cfippicker</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleExecutable</key>
    <string>CFIPPicker</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.utilities</string>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSSupportsAutomaticTermination</key>
    <false/>
</dict>
</plist>
PLIST

# 临时签名（本机运行用，避免 Gatekeeper 拦截本地构建产物）
codesign --force --deep --sign - "$APP_DIR" 2>/dev/null || true

echo "==> 完成: $APP_DIR"

if [[ "${1:-}" == "--open" ]]; then
    open "$APP_DIR"
fi
