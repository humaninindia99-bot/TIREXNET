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
  all sync the chosen config into the client and activate it — the selected
  TheFeed profile first, then the Settings default, then the built-in
  default. The sync payload carries every field (`n/sk/d/c/m/api/r` plus
  unknown parameters) and keeps client-stored fields (auto-update list,
  pinned channels, query mode, rate limit, timeout, scatter, auto-scan)
- sync runs the client's real resolver check (`skipCheck=false`): the
  status line shows checking → connected only when a resolver actually
  answered the config's encrypted metadata probe or channels loaded, with
  healthy/total resolvers, best resolver latency and channel count. A
  saved-but-unanswered config is never shown as connected; Connect waits
  (bounded) for that answer and fails honestly if none comes
- **Refresh feed** re-fetches channel metadata/messages; the client's
  on-disk cache keeps serving channels, messages and media meanwhile
- Settings → Telegram · TheFeed sets the default server config and
  auto-start. Empty default = the built-in public TheFeed configs offered
  inside the Telegram page, until the TIREXNET server config is set there
- every sync also seeds all built-in upstream default profiles (news,
  VPN/configs, Twitter/X, messenger, telegram proxy) with their shared
  resolver preset into the client, stored without probing; the user's
  chosen config is synced and activated last and stays active. A profile
  that carries a single announcement channel (telegram proxy) therefore
  never looks like the whole feed — the other profiles and their many
  channels are already there to switch to. With no chosen config, the
  defaults are seeded and, on a fresh client only, the news profile is
  activated; an already-active profile is never switched away from

## Compact messages

The upstream feed renders every cached message of a channel at once.
TIREXNET injects a small layer over that unmodified UI (feed messages
only; Mirror, chat, Telegram, resolvers and settings are untouched):

- newest 30 messages first, «پیام‌های قدیمی‌تر» reveals older ones
  30 at a time without losing scroll position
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
