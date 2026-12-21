#!/usr/bin/env bash
# Installs TIREXNET for the current user (no root needed): ~/.local/opt/tirexnet + menu entry.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
dest="${HOME}/.local/opt/tirexnet"
mkdir -p "$dest" "${HOME}/.local/bin" "${HOME}/.local/share/applications" "${HOME}/.local/share/icons/hicolor/512x512/apps"
rm -rf "$dest"/*
cp -r "$here"/. "$dest"/
rm -f "$dest/install.sh" "$dest/tirexnet.desktop"
chmod +x "$dest/TIREXNET" "$dest/engines/xray/xray"
ln -sf "$dest/TIREXNET" "${HOME}/.local/bin/tirexnet"
cp "$here/tirexnet.png" "${HOME}/.local/share/icons/hicolor/512x512/apps/tirexnet.png"
sed -e "s|@EXEC@|${dest}/TIREXNET|" -e "s|@ICON@|tirexnet|" "$here/tirexnet.desktop" > "${HOME}/.local/share/applications/tirexnet.desktop"
command -v update-desktop-database >/dev/null && update-desktop-database "${HOME}/.local/share/applications" || true
command -v xdg-mime >/dev/null && xdg-mime default tirexnet.desktop x-scheme-handler/tirexnet || true
echo "TIREXNET installed in $dest. Start it from your application menu or run: tirexnet"
echo "Uninstall: rm -rf $dest ~/.local/bin/tirexnet ~/.local/share/applications/tirexnet.desktop"
