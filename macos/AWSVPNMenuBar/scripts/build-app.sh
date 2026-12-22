#!/usr/bin/env bash
# Create AWS VPN.app from the release binary.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
APP_NAME="AWS VPN"
EXECUTABLE="AWSVPNMenuBar"
BUNDLE_ID="dev.awsvpncli.menubar"
INSTALL_DIR="${INSTALL_DIR:-${HOME}/Applications}"

usage() {
    cat <<EOF
Usage: $(basename "$0") [--install] [--launch | --no-launch] [--universal] [--version <ver>] [--sign <identity>] [--zip <path>]

  (no option)       Build the release binary and assemble .build/${APP_NAME}.app.
  --install         Also install the bundle into \${INSTALL_DIR} (default: ~/Applications).
                    A running instance stops before the install and starts again after it.
  --launch          Start the app after the build.
  --no-launch       Do not start the app, even if an instance was running.
  --universal       Build a universal macOS binary (arm64 + x86_64).
  --version <ver>   Override CFBundleShortVersionString (default: git tag or 0.1.0).
  --sign <identity> Code-sign with Developer ID identity + hardened runtime + timestamp
                    (default: ad-hoc "-" unless SIGN_IDENTITY env var is set).
  --zip <path>      Archive the assembled .app with ditto -c -k --keepParent.
EOF
}

INSTALL=0
LAUNCH=auto
UNIVERSAL=0
VERSION_OVERRIDE=""
SIGN_IDENTITY="${SIGN_IDENTITY:-}"
ZIP_PATH=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --install) INSTALL=1; shift ;;
        --launch) LAUNCH=yes; shift ;;
        --no-launch) LAUNCH=no; shift ;;
        --universal) UNIVERSAL=1; shift ;;
        --version) VERSION_OVERRIDE="${2:-}"; shift 2 ;;
        --sign) SIGN_IDENTITY="${2:-}"; shift 2 ;;
        --zip) ZIP_PATH="${2:-}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown argument: $1" >&2; usage >&2; exit 1 ;;
    esac
done

cd "${PKG_DIR}"

SWIFT_BUILD_ARGS=(-c release)
if [[ "${UNIVERSAL}" -eq 1 ]]; then
    echo "==> Building ${APP_NAME} (universal arm64 + x86_64 release)..."
    SWIFT_BUILD_ARGS+=(--arch arm64 --arch x86_64)
else
    echo "==> Building ${APP_NAME} (release)..."
fi

swift build "${SWIFT_BUILD_ARGS[@]}"

BIN_DIR="$(swift build "${SWIFT_BUILD_ARGS[@]}" --show-bin-path)"
BIN_PATH="${BIN_DIR}/${EXECUTABLE}"
if [[ ! -x "${BIN_PATH}" ]]; then
    echo "error: built binary not found at ${BIN_PATH}" >&2
    exit 1
fi

if [[ -n "${VERSION_OVERRIDE}" ]]; then
    VERSION="${VERSION_OVERRIDE}"
else
    VERSION="$(git -C "${PKG_DIR}" describe --tags --exact-match 2>/dev/null || echo "0.1.0")"
fi
SHORT_VERSION="${VERSION#v}"
BUILD_NUMBER="$(git -C "${PKG_DIR}" rev-parse --short HEAD 2>/dev/null || echo "1")"

# Assemble and sign the bundle in the build directory. The install step copies it.
STAGED_BUNDLE="${PKG_DIR}/.build/${APP_NAME}.app"
echo "==> Assembling ${STAGED_BUNDLE} (version ${SHORT_VERSION}, build ${BUILD_NUMBER})..."
rm -rf "${STAGED_BUNDLE}"
mkdir -p "${STAGED_BUNDLE}/Contents/MacOS" "${STAGED_BUNDLE}/Contents/Resources"
cp "${BIN_PATH}" "${STAGED_BUNDLE}/Contents/MacOS/${EXECUTABLE}"
chmod 0755 "${STAGED_BUNDLE}/Contents/MacOS/${EXECUTABLE}"

# Create standard and Retina icons before code signing.
ICONSET="${PKG_DIR}/.build/AppIcon.iconset"
mkdir -p "${ICONSET}"
for size in 16 32 128 256 512; do
    base="${ICONSET}/icon_${size}x${size}"
    sips -Z "${size}" Resources/AppIcon.png --out "${base}.png" >/dev/null
    sips -Z "$((size * 2))" Resources/AppIcon.png --out "${base}@2x.png" >/dev/null
done
iconutil -c icns "${ICONSET}" -o "${STAGED_BUNDLE}/Contents/Resources/AppIcon.icns"

cat > "${STAGED_BUNDLE}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>${EXECUTABLE}</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon.icns</string>
    <key>CFBundleIdentifier</key>
    <string>${BUNDLE_ID}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>${APP_NAME}</string>
    <key>CFBundleDisplayName</key>
    <string>${APP_NAME}</string>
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

if [[ -n "${SIGN_IDENTITY}" ]]; then
    echo "==> Signing ${STAGED_BUNDLE} with Developer ID (${SIGN_IDENTITY})..."
    codesign --force --deep --options runtime --timestamp --sign "${SIGN_IDENTITY}" "${STAGED_BUNDLE}"
    codesign --verify --deep --strict --verbose=2 "${STAGED_BUNDLE}"
else
    echo "==> Ad-hoc signing ${STAGED_BUNDLE}..."
    codesign --force --deep --sign - "${STAGED_BUNDLE}"
fi

if [[ -n "${ZIP_PATH}" ]]; then
    echo "==> Archiving ${STAGED_BUNDLE} -> ${ZIP_PATH}..."
    mkdir -p "$(dirname "${ZIP_PATH}")"
    rm -f "${ZIP_PATH}"
    ditto -c -k --keepParent "${STAGED_BUNDLE}" "${ZIP_PATH}"
fi

APP_BUNDLE="${STAGED_BUNDLE}"
WAS_RUNNING=0

is_our_app() {
    [[ "$(plutil -extract CFBundleIdentifier raw -o - "$1/Contents/Info.plist" 2>/dev/null)" == "${BUNDLE_ID}" ]]
}

if [[ "${INSTALL}" -eq 1 ]]; then
    APP_BUNDLE="${INSTALL_DIR}/${APP_NAME}.app"
    LEGACY_BUNDLE="${INSTALL_DIR}/${EXECUTABLE}.app"
    mkdir -p "${INSTALL_DIR}"
    if [[ -e "${APP_BUNDLE}" || -L "${APP_BUNDLE}" ]] && ! is_our_app "${APP_BUNDLE}"; then
        echo "error: another app uses ${APP_BUNDLE}" >&2
        exit 1
    fi

    # Stop a running instance before the bundle changes.
    if pgrep -x "${EXECUTABLE}" >/dev/null 2>&1; then
        echo "==> Stopping the running ${APP_NAME} instance..."
        WAS_RUNNING=1
        pkill -x "${EXECUTABLE}" || true
        sleep 0.5
    fi

    rm -rf "${APP_BUNDLE}"
    cp -R "${STAGED_BUNDLE}" "${APP_BUNDLE}"
    if [[ -d "${LEGACY_BUNDLE}" ]] && is_our_app "${LEGACY_BUNDLE}"; then
        rm -rf "${LEGACY_BUNDLE}"
    fi
    echo "==> Installed ${APP_BUNDLE}"
else
    echo "==> Built ${APP_BUNDLE} (use --install to copy it into ${INSTALL_DIR})"
fi

if [[ "${LAUNCH}" == "yes" || ( "${LAUNCH}" == "auto" && "${WAS_RUNNING}" -eq 1 ) ]]; then
    echo "==> Launching ${APP_BUNDLE}..."
    open "${APP_BUNDLE}"
fi
