# Telegram · TheFeed inside TIREXNET (Windows)

The **Telegram** button (Telegram logo + "Telegram") in the navigation opens
the complete TheFeed experience inside TIREXNET — not a link to another app:

- **Feed** — Telegram channels (and X accounts) read through encrypted DNS
- **Mirror** — read-only channel mirror with stable media rendering
- **Chat** — end-to-end encrypted messenger between users of the same server
- **Telegram** — sign in with your own Telegram account; MTProto carried
  inside DNS queries (chats, groups, channels, bots, media up to the
  upstream limits)
- **Resolvers** — shared resolver bank, named lists and scanner
- **Settings** — display, connection, storage, backup, configs (including
  the built-in public configs)

## How it runs

TheFeed is MIT-licensed (Copyright (c) 2026 Sarto,
https://github.com/sartoopjj/thefeed). TIREXNET builds its client
unmodified from the pinned commit in `scripts/engines.lock.json`
(`additionalRuntimes.TheFeed`) for x86, x64 and arm64, ships it as
`engines\thefeed\thefeed-client.exe` in every Setup/Portable/universal
package, and starts it as a local sidecar bound to `127.0.0.1` on a random
port behind a per-run random password. The Telegram page embeds that local
UI with WebView2 and is the only holder of the password; external links open
in the system browser. Client data (configs, chat identity, Telegram
sessions, caches) lives under `%APPDATA%\TIREXNET\thefeed`.

## Configs

`thefeed://domain/passphrase?n=name&sk=serverkey&d=extra,domains&r=resolvers`
configs are first-class TIREXNET profiles:

- import from clipboard / link / file / QR like every other format
- structured decoder: name, domain, passphrase, pinned server key (`sk=`),
  extra domains (`d=`), resolvers (`r=`) as separate editable fields;
  unknown parameters are preserved
- manual entry ("Telegram · TheFeed") and share/export
- **Connect** on a TheFeed profile (or "Use selected profile" on the
  Telegram page) imports it into the client and activates it
- Settings → Telegram · TheFeed sets the default server config and
  auto-start. Empty default = the built-in public TheFeed configs offered
  inside the Telegram page, until the TIREXNET server config is set there.

Chat and Telegram-over-DNS need their own sub-domains enabled on the server
(`--chat-domains`, `--mtproto-domains` upstream) and a pinned `sk=` for the
client to verify signed server capabilities; a feed-only server still
serves Feed/Mirror. Speed is bounded by DNS: text is fine, large media is
slow — that is the upstream design for networks where only DNS passes.
