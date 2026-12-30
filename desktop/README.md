# TIREXNET for Linux and macOS

Avalonia 11 (.NET 8) desktop app with the same "Paper & Burgundy" design (light + dark) and the same pages as the Windows
client: Dashboard (connect orb, system proxy Set/Clear, servers, live stats), Profiles, Account, Settings, Logs & diagnostics, tray.

## How it relates to the Windows app
`windows/src/TIREXNET.Core` is compiled straight into this project (profile parsing, validation, Xray config builder, panel
API, encrypted stores), so both apps behave identically. Windows-only pieces are replaced in `src/TIREXNET.Desktop/Shim` and
`Platform`: AES-GCM store (instead of DPAPI), XDG / Application Support folders, GNOME/KDE/macOS system proxy.
The `windows/` folder is not modified by this project.

## Scope of v1
* Runs VLESS / VMess / Trojan / Shadowsocks / Xray JSON profiles as a local SOCKS5 + HTTP proxy with Xray-core (bundled by CI).
* Not included: full-device VPN (TUN needs root on Linux and a Network Extension on macOS), WireGuard, AmneziaWG, SlipNet,
  OpenVPN, the manual profile editor and auto-update. Those profiles can be imported and synced but cannot connect here.

## Install
* **Linux (x64):** extract the `.tar.gz`, run `./install.sh` (installs into `~/.local/opt/tirexnet`, no root).
* **macOS:** unzip, move `TIREXNET.app` to Applications. The app is ad-hoc signed, not notarised: first launch via
  right-click > Open, or `xattr -dr com.apple.quarantine /Applications/TIREXNET.app`.

## Data
Linux `~/.config/tirexnet`, macOS `~/Library/Application Support/TIREXNET` (profiles encrypted, key file mode 0600).
Override with `TIREXNET_DATA_DIR`.

## Build
`dotnet test desktop/tests/TIREXNET.Desktop.Tests` · `dotnet publish desktop/src/TIREXNET.Desktop -c Release -r linux-x64 --self-contained`
Put `xray`, `geoip.dat`, `geosite.dat` into `engines/xray/` next to the binary (CI does this and verifies the upstream SHA-256).
