#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
ICON_BASE="${HOME}/.local/share/icons/hicolor"
PIXMAPS_DIR="${HOME}/.local/share/pixmaps"

mkdir -p "${BIN_DIR}" "${APP_DIR}" "${ICON_BASE}/scalable/apps" "${PIXMAPS_DIR}"

install -Dm755 "${ROOT_DIR}/target/release/packboy" "${BIN_DIR}/packboy"
install -Dm755 "${ROOT_DIR}/target/release/packboy-gui" "${BIN_DIR}/packboy-gui"
install -Dm644 "${ROOT_DIR}/packaging/linux/packboy.svg" "${ICON_BASE}/scalable/apps/packboy.svg"

for size in 32 48 64 128 256; do
    mkdir -p "${ICON_BASE}/${size}x${size}/apps"
    install -Dm644 \
        "${ROOT_DIR}/packaging/linux/icons/png/packboy-${size}.png" \
        "${ICON_BASE}/${size}x${size}/apps/packboy.png"
done

install -Dm644 "${ROOT_DIR}/packaging/linux/icons/png/packboy-128.png" "${PIXMAPS_DIR}/packboy.png"

# Ensure hicolor index.theme exists so GNOME/KDE resolves ~/.local/share/icons immediately
if [ ! -f "${ICON_BASE}/index.theme" ] && [ -f /usr/share/icons/hicolor/index.theme ]; then
    cp /usr/share/icons/hicolor/index.theme "${ICON_BASE}/index.theme"
fi

sed -e "s|^Exec=.*|Exec=${BIN_DIR}/packboy-gui %F|" \
    -e "s|^Icon=.*|Icon=packboy|" \
    "${ROOT_DIR}/packaging/linux/packboy.desktop" > "${APP_DIR}/packboy.desktop"
chmod 644 "${APP_DIR}/packboy.desktop"

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "${APP_DIR}" || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t "${ICON_BASE}" 2>/dev/null || true
fi

echo "Installed Packboy successfully:"
echo "  CLI:      ${BIN_DIR}/packboy"
echo "  Desktop:  ${BIN_DIR}/packboy-gui"
echo "  Icons:    ${ICON_BASE}/{32..256,scalable}/apps/packboy.{png,svg}"
echo "  Launcher: ${APP_DIR}/packboy.desktop"
