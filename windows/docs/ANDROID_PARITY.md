# Android → Windows feature audit

Source of truth: the Android sources under `app/` (read only). Status words: **Done** = implemented in the Windows code, **Partial** = implemented with limits (stated), **Missing** = not implemented yet.
Nothing here is "verified" until it has run on Windows: the author's sandbox has no .NET or Windows, so the GitHub Actions Windows run and manual testing are the proof.

Last audited: 2026-11-17 against Android `MainActivity.kt` (settings, manual entry, share), `ManualProfile.kt`, `TirexNetShare.kt`.

## Profiles

| Android | Windows | Notes |
|---|---|---|
| Paste / link / file import, one profile per line | Done | multi-line, subscription bodies (plain/base64), `.conf`, `.ovpn`, `.json` |
| Manual entry with protocol chips and one input per field | Done | `Add manually…`: VLESS, VMess, Trojan, Shadowsocks, WireGuard, AmneziaWG, SlipNet modes, MasterDNS, StormDNS, CottenDNS, MHRV, Patterniha, TIREXNET DNS (all fields: v/tag/name/domain/pubkey/token/resolvers/query_types/mtu/dns_tcp/mode/quota/expiry), DNS Changer, OpenVPN, Xray JSON. Fields appear only when they apply. Validated with the same rules as an import |
| Manual SlipNet / MasterDNS / CottenDNS / StormDNS / MHRV / DNS Changer forms | Done | structured forms in `Add manually…`; DNS Changer also has a Windows engine (netsh, restores previous DNS on stop, needs administrator rights; not yet run on Windows) |
| Decoded field editor (Address, Port, UUID, Network, Security…) | Done | structured decoder for every format (VLESS, VMess, Trojan, Shadowsocks, WireGuard/AmneziaWG, SlipNet plain+enc, Soar, MasterDNS, StormDNS, CottenDNS, MHRV, Patterniha, DNS Changer, TIREXNET DNS, `tirexnet://share/`, OpenVPN, Xray JSON): every internal part is a separate editable field, unknown/extra parts are preserved under "Advanced / Preserved fields"; round-trip tests in `windows/tests`. Secrets masked in read-only view |
| Edit TLS serverName | Done | `SNI` field of the editor |
| Duplicate profile | Missing | |
| Share: Normal / Protected (`tirexnet://share/v1/`, AES-256-GCM) | Done | `Share / Export…` |
| Share: copy, file, QR code on device | Done | QR up to 2000 characters (same limit as Android); QRCoder library |
| Scan QR to add a config | Done | `Scan QR…` in Profiles: image file, clipboard image, or webcam (FlashCap); ZXing decode; the full structured decoder opens before saving; clear errors for invalid QR / no webcam / denied camera. Not yet run with a real webcam |
| Protected profiles (connect, disconnect, delete only; server hidden) | Done | address, port and credentials hidden in lists, details and edit; app-level lock only |
| Panel (subscription) profiles read-only, not shareable | Done | |
| `slipnet-enc://` profiles | Blocked | the decryption key is embedded in the Android build and is not in any repository; it must be supplied by the owner |
| Country flag | Partial | optional country code stored per profile (manual entry, shares); flags are not drawn yet |
| Ping, lowest ping, Smart connect | Done | |

## Engines

| Android | Windows | Notes |
|---|---|---|
| Xray (VLESS, VMess, Trojan, Shadowsocks, JSON, Reality, xhttp) | Done | Xray-core pinned; never downgraded |
| WireGuard | Done | official tunnel service |
| AmneziaWG | Done | amneziawg-windows-client |
| SlipNet (DNSTT, NoizDNS, VayDNS, SSH, DoH, …) | Partial | runs only as a hidden CLI inside TIREXNET (localhost SOCKS5), never as a separate GUI. Slipstream / Snowflake / Naive depend on the upstream CLI |
| MasterDNS / CottenDNS / StormDNS | Partial | `DnsTunnelEngine` + pinned runtimes in the build; not yet run on Windows |
| OpenVPN | Not shipped | by decision; profiles are recognised and explained, no runtime is installed or started |
| MHRV (+ CA certificate export) | Missing | the `mhrv-rs` runtime is bundled by the build, but the app has no engine, profile type or CA export for it yet |
| Patterniha SNI fragmentation / SNI spoof | Missing | the `snispf` runtime is bundled by the build; no engine or UI yet |
| DNS Changer (DNS-only mode) | Done | `dnschanger://` import/manual/decoder + netsh engine with restore; needs administrator rights; not yet run on Windows |
| Soar | Done | `soar://` (URL and JSON forms) import converts to the SlipNet Soar runtime; structured decoder edits the original form |

## Connection

| Android | Windows | Notes |
|---|---|---|
| VPN mode / Proxy mode | Done | VPN = tun2socks + Wintun (needs administrator) |
| Fast connect on any network | Done | server address looked up by system DNS, UDP and DNS-over-HTTPS **in parallel**; last good address cached, so reconnecting is instant |
| Split tunneling by app | Missing | needs per-app routing (WFP); bypass **networks** (CIDR) are available |
| Bypass networks, DNS, MTU | Done | |
| Traffic totals, speed, duration | Done | |
| Crash recovery of routes / adapter | Done | journal + stale tun2socks cleanup |
| Notifications, quick tile | Partial | tray icon only |

## Settings

| Android card | Windows | Notes |
|---|---|---|
| Connection: engine, mode | Done | |
| Connection: split tunneling | Missing | see above |
| Network & DNS: DNS servers | Done | |
| Network & DNS: SlipNet global settings (protocol, tunnels, leak protection, MTU, pools, buffers) | Missing | per-profile options inside `slipnet://` links are passed through |
| Network & DNS: website ping target (HTTP) | Missing | |
| Advanced: TLS server name | Done | profile editor |
| Advanced: SNI fragmentation, MHRV CA | Missing | |
| Data: logs, diagnostics | Done | |
| Data: clear saved config | Done | Delete profile; **Clear server address cache**; **Open data folder** |
| About: privacy, version, updates, developer links | Done | Privacy text, version, OTA update check (repository: Humanham36521455/TIREXNET), developer links |
| Panel login (PasarGuard, AliPanel) | Done | registration is not available |

## Remaining work, in order

1. Run the Windows build and test VLESS in Proxy and VPN mode on a real PC.
2. HTTP ping target, duplicate profile, flags.
3. SlipNet global settings that the upstream CLI honours.
4. Per-app split tunneling (WFP) — large.
5. MHRV, SNI fragmentation, DNS Changer, Soar.
6. `slipnet-enc://` once the owner supplies the key.
