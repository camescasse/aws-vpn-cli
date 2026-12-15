#!/usr/bin/env bash
# Builds the release binary and assembles AWSVPNMenuBar.app.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
APP_NAME="AWSVPNMenuBar"
BUNDLE_ID="dev.awsvpncli.menubar"
INSTALL_DIR="${INSTALL_DIR:-${HOME}/Applications}"

usage() {
    cat <<EOF
Usage: $(basename "$0") [--install] [--launch | --no-launch]

  (no option)   Build the release binary and assemble .build/${APP_NAME}.app.
  --install     Also install the bundle into \${INSTALL_DIR} (default: ~/Applications).
                A running instance stops before the install and starts again after it.
  --launch      Start the app after the build.
  --no-launch   Do not start the app, also if an instance was running.
EOF
}

INSTALL=0
LAUNCH=auto

for arg in "$@"; do
    case "$arg" in
        --install) INSTALL=1 ;;
        --launch) LAUNCH=yes ;;
        --no-launch) LAUNCH=no ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $arg" >&2; usage >&2; exit 1 ;;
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

# Assemble and sign the bundle in the build directory. The install step copies it.
STAGED_BUNDLE="${PKG_DIR}/.build/${APP_NAME}.app"
echo "==> Assembling ${STAGED_BUNDLE}..."
rm -rf "${STAGED_BUNDLE}"
mkdir -p "${STAGED_BUNDLE}/Contents/MacOS" "${STAGED_BUNDLE}/Contents/Resources"
cp "${BIN_PATH}" "${STAGED_BUNDLE}/Contents/MacOS/${APP_NAME}"
chmod 0755 "${STAGED_BUNDLE}/Contents/MacOS/${APP_NAME}"

cat > "${STAGED_BUNDLE}/Contents/Info.plist" <<EOF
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

echo "==> Ad-hoc signing ${STAGED_BUNDLE}..."
codesign --force --deep --sign - "${STAGED_BUNDLE}"

APP_BUNDLE="${STAGED_BUNDLE}"
WAS_RUNNING=0

if [[ "${INSTALL}" -eq 1 ]]; then
    APP_BUNDLE="${INSTALL_DIR}/${APP_NAME}.app"
    mkdir -p "${INSTALL_DIR}"

    # Stop a running instance before the bundle changes.
    if pgrep -x "${APP_NAME}" >/dev/null 2>&1; then
        echo "==> Stopping the running ${APP_NAME} instance..."
        WAS_RUNNING=1
        pkill -x "${APP_NAME}" || true
        sleep 0.5
    fi

    rm -rf "${APP_BUNDLE}"
    cp -R "${STAGED_BUNDLE}" "${APP_BUNDLE}"
    echo "==> Installed ${APP_BUNDLE}"
else
    echo "==> Built ${APP_BUNDLE} (use --install to copy it into ${INSTALL_DIR})"
fi

if [[ "${LAUNCH}" == "yes" || ( "${LAUNCH}" == "auto" && "${WAS_RUNNING}" -eq 1 ) ]]; then
    echo "==> Launching ${APP_BUNDLE}..."
    open "${APP_BUNDLE}"
fi
