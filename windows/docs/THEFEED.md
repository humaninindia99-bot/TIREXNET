# Telegram · TheFeed inside TIREXNET (Windows)

The **Telegram** button (Telegram logo + "Telegram") in the navigation opens
the complete TheFeed experience inside TIREXNET — not a link to another app:

- **Feed** — Telegram channels (and X accounts) read through encrypted DNS
- **Mirror** — read-only channel mirror with stable media rendering
- **Chat** — end-to-end encrypted messenger between users of the same server
- **Telegram** — sign in with your own Telegram account; MTProto carried
  inside DNS queries (chats, groups, channels, bots, media up to the
  upstream limits)
- **Resolvers** — shared resolver bank, named lists (each config's
  resolvers grouped under its name) and scanner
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

`thefeed://domain/passphrase?n=name&sk=serverkey&d=extra,domains&c=chat&m=telegram&api=…&r=resolvers`
configs are first-class TIREXNET profiles:

- import from clipboard / link / file / QR like every other format
- structured decoder: name, domain, passphrase, pinned server key (`sk=`),
  extra domains (`d=`), chat domains (`c=`), Telegram domains (`m=`),
  TirexNet API base (`api=`), resolvers (`r=`) as separate editable fields;
  unknown parameters are preserved verbatim
- manual entry ("Telegram · TheFeed", including `c=`/`m=` and extra
  parameters) and share/export
- opening the Telegram page, **Start Telegram**, **Reload** and **Connect**
  all reconcile the managed configs and activate the chosen one — the
  selected TheFeed profile first, then the Settings default — but only
  when it is enabled. The sync payload carries every field
  (`n/sk/d/c/m/api/r` plus unknown parameters) and keeps client-stored
  fields (auto-update list, pinned channels, query mode, rate limit,
  timeout, scatter, auto-scan)

## Config management (Settings → Telegram · TheFeed)

- **Install** any `thefeed://` config in Settings (also import / manual
  entry / QR / Connect as before); a config you install can start
  enabled, and is kept as a normal encrypted profile. Configs installed
  inside the client's own Settings are adopted by domain.
- **Built-in defaults are OFF by default** — they are never all seeded,
  connected or active. Each config (default, installed, adopted) has
  its own persistent **Enabled** toggle; the choice survives restarts.
- **Only enabled configs sync** into the client or bring channels.
  Disabling a config removes it (and its resolver lists) from the
  client; chat/Telegram servers follow the same rule.
- **Delete is real and permanent**, built-in defaults included: the
  config is removed from the client, its resolver lists and its
  exclusive bank resolvers are removed, and a tombstone
  (`thefeed-management.json`, domains only — no secrets) stops it from
  ever being re-seeded after a restart. Installing the config again is
  the only way back.
- **Resolvers are grouped by config name**: in Settings under
  "Resolvers by config", and in the client's Resolvers section as a
  named list per enabled config, plus a `<name> · سالم` list holding
  only that config's scan-healthy resolvers.
- **Scan first, then only healthy resolvers work.** Before a config
  connects, its resolvers are scanned in light bounded batches
  (32 per batch, at most 96, concurrency 8, 4 s probes, stopping once
  4 healthy answered; previously healthy first). IPv4:53 resolvers go
  through the client's real scanner (decodable-metadata probe for that
  profile); custom-port/IPv6 resolvers get a bounded DNS probe so they
  are not lost. The scan result (`healthy/scanned`, best latency) is
  shown in Settings and on the Telegram page and stored per config.
  Only the healthy list is selected/activated — with no healthy
  resolver the config is honestly not connected, never shown as such.
  While reconciling/scanning, an empty "off" list is selected so no
  unscanned resolver pool is put to work.
- **Refresh feed** re-fetches channel metadata/messages for the enabled
  active config; the client's on-disk cache keeps serving meanwhile.
  A disabled/deleted active config is never refreshed.
- Settings → Telegram · TheFeed also sets the optional default server
  config and auto-start. Empty default = no default chosen; enable a
  built-in config or install your own.

## Compact messages

The upstream feed renders every cached message of a channel at once.
TIREXNET injects a small layer over that unmodified UI (feed messages
only; Mirror, chat, Telegram, resolvers and settings are untouched):

- newest 20 messages first, «۲۰ پیام قبلی‌تر» reveals older ones
  20 at a time without losing scroll position
- search/filter inside the open channel (Persian/Arabic letter and ZWNJ
  tolerant), with a result count
- long posts collapsed behind «ادامه» / «بستن»
- compact bubbles and capped media previews; media download cards keep
  working exactly as upstream

Chat and Telegram-over-DNS need their own sub-domains enabled on the server
(`--chat-domains`, `--mtproto-domains` upstream) and a pinned `sk=` for the
client to verify signed server capabilities; a feed-only server still
serves Feed/Mirror. Speed is bounded by DNS: text is fine, large media is
slow — that is the upstream design for networks where only DNS passes.
