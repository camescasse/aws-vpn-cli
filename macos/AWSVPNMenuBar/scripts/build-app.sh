#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
APP_NAME="AWSVPNMenuBar"
BUNDLE_ID="dev.awsvpncli.menubar"
INSTALL_DIR="${INSTALL_DIR:-${HOME}/Applications}"
APP_BUNDLE="${INSTALL_DIR}/${APP_NAME}.app"
LAUNCH=1

for arg in "$@"; do
    case "$arg" in
        --no-launch) LAUNCH=0 ;;
        *) echo "Unknown argument: $arg" >&2; exit 1 ;;
    esac
done

echo "==> Building ${APP_NAME} (release)..."
cd "${PKG_DIR}"
swift build -c release

BIN_DIR="$(swift build -c release --show-bin-path)"
BIN_PATH="${BIN_DIR}/${APP_NAME}"
if [[ ! -x "${BIN_PATH}" ]]; then
    echo "error: built binary not found at ${BIN_PATH}" >&2
    exit 1
fi

VERSION="$(git -C "${PKG_DIR}" describe --tags --exact-match 2>/dev/null || echo "0.1.0")"
SHORT_VERSION="${VERSION#v}"
BUILD_NUMBER="$(git -C "${PKG_DIR}" rev-parse --short HEAD 2>/dev/null || echo "1")"

echo "==> Assembling ${APP_BUNDLE}..."
mkdir -p "${INSTALL_DIR}"

# Stop any running instance cleanly before replacing the bundle.
if pgrep -x "${APP_NAME}" >/dev/null 2>&1; then
    echo "==> Stopping existing ${APP_NAME} instance..."
    pkill -x "${APP_NAME}" || true
    sleep 0.5
fi

rm -rf "${APP_BUNDLE}"
mkdir -p "${APP_BUNDLE}/Contents/MacOS" "${APP_BUNDLE}/Contents/Resources"
cp "${BIN_PATH}" "${APP_BUNDLE}/Contents/MacOS/${APP_NAME}"
chmod 0755 "${APP_BUNDLE}/Contents/MacOS/${APP_NAME}"

cat > "${APP_BUNDLE}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>${APP_NAME}</string>
    <key>CFBundleIdentifier</key>
    <string>${BUNDLE_ID}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>${APP_NAME}</string>
    <key>CFBundleDisplayName</key>
    <string>AWS VPN</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${SHORT_VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${BUILD_NUMBER}</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
</dict>
</plist>
EOF

echo "==> Ad-hoc signing ${APP_BUNDLE}..."
codesign --force --deep --sign - "${APP_BUNDLE}"

echo "==> Installed ${APP_BUNDLE}"

if [[ "${LAUNCH}" -eq 1 ]]; then
    echo "==> Launching ${APP_BUNDLE}..."
    open "${APP_BUNDLE}"
fi
