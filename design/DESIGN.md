# TIREXNET Design System — Redesign Edition

## Visual Direction: Premium Tunnel Client

**Brand identity:** A premium, modern VPN/tunnel client for secure networking. The design conveys trust, performance, and technological sophistication — not a generic AI dashboard or template collection.

**Core principle:** Every visual decision serves the user's need to establish, manage, and monitor secure connections. Nothing is decorative for decoration's sake.

### Color Palette (DS v2 — enhanced)

| Token | Dark (Both Platforms) | Light (Android) | Purpose |
|---|---|---|---|
| `bg0` / canvas | `#05070D` | `#F8F9FA` | Primary surface — near-black navy for low-light comfort |
| `bg1` / canvas-soft | `#0A0F1A` | `#E9EDEF` | Secondary surfaces, panels, card backgrounds |
| `bg2` / raised | `#111827` | `#F0F2F5` | Elevated cards, modals, dialog backgrounds |
| `accent` / primary | `#0070F3` | `#0070F3` | Brand primary — buttons, active states, highlights |
| `accent-2` / mesh | `#38BDF8` | `#00DFD8` | Reserved for decorative orb/badge glows only — NOT for general UI |
| `ice` | `#7DD3FC` | `#6C8BD5` | Subtle accents, hover states, secondary highlights |
| `violet` | `#7928CA` | `#A78BFA` | Secondary action, links, error/warning highlights |
| `success` | `#34CA97` | `#21BA45` | Success states, confirmations |
| `warning` | `#F5A623` | `#F2C94C` | Warnings, caution notices |
| `error` | `#EE5A6A` | `#EA5B3C` | Error states, destructive actions |
| `text` | `#F2F5FA` | `#171717` | Primary body text |
| `muted` | `#A8B3C7` | `#4D4D4D` | Secondary text, placeholders, disabled states |
| `dim` | `#8A99B5` | `#666666` | Subtle dividers, inactive elements |
| `stroke` | `#7896BE` @30% opacity | `#A0A0A0` | Dividers, input borders, subtle separation |
| `stroke-active` | `#DC0090FF` | `#0090FF` | Focus state, active borders |
| `field-fill` | `#5C03060C` | `#FFFFFF` | Input background — subtle tinted glass |
| `on-primary` | `#FFFFFF` | `#FFFFFF` | Text on primary buttons |

### Typography

**Type scale (all platforms):**

| Size | Role | Font |
|---|---|---|
| 11–12px | Caption, small labels | System sans‑serif, weight 400 |
| 13–14px | Body text, inputs | System sans‑serif, weight 400–500 |
| 15px | Card title, section header | System sans‑serif, weight 500 |
| 17px | Page header, main title | System sans‑serif, weight 600 |
| 20px+ | Section headlines (rare) | System sans‑serif, weight 600–700 |

**Android:** `sans-serif` medium/bold via `tv()` helper (weight 400/500/600)
**Windows:** Segoe UI Variable family, 9–13pt optical sizes

**Line height:** 1.4 for body, 1.2 for captions, 1.1 for large type
**Letter spacing:** 0.02–0.08 depending on size and weight — never default

### Spacing System

**Base grid:** 8dp / 8sp across both platforms

| Semantic | Value | Usage |
|---|---|---|
| `spacexxs` | 4dp | Micro‑gap between tightly packed elements |
| `xs` | 8dp | Default padding, tight spacing |
| `sm` | 12dp | Section inner spacing |
| `md` | 16dp | Card padding, form field spacing |
| `lg` | 20dp | Screen-level padding, main content inset |
| `xl` | 24dp | Page padding, dialog inset |
| `xxl` | 32dp | Major section separation, window margins |

**Android:** `Kit.dp()` and `Kit.dpf()` utilities
**Windows:** `ControlPadding`, `Thickness` resources using the same values

### Layout Grid

**Android:** LinearLayout-based with `MATCH_PARENT`/`WRAP_CONTENT`, constrained positioning using margins
**Windows:** WPF Grid with shared row/column definitions, `*` for flexible columns

**Main content width:**
- Android: Full screen width, optimized for 360dp–414dp phone ranges
- Windows: 1120px default, min 980px, responsive down to 760px

**Sidebar (Windows only):** 232px fixed, collapsible to icon-only mode at <980px width

### Corner Radius Scale

| Radius | Value | Usage |
|---|---|---|
| `radius-xxs` | 4dp | Small pill tags, chip corners |
| `radius-xs` | 8dp | Minor corners, subtle rounding |
| `radius-sm` | 12dp | Input fields, list row corners |
| `radius-md` | 16dp | Standard cards, nav items |
| `radius` | 20dp | Primary cards, modals, dialogs |
| `radius-lg` | 24dp | Modal panels, bottom sheets |
| `radius-xl` | 32dp | Major containers, windows |

**Consistent across both platforms** — the `GlassCard` widget on Android and `GlassCard` style on WPF both use this scale.

### Iconography

**Style:** Line-art vectors, 24dp stroke height (unless otherwise noted), rounded caps, no fills
**Palette:** Rendered in `Palette.cyan` (`#0070F3`), `Palette.muted` (`#A8B3C7`), or `Palette.accent` (`#0070F3`) depending on context
**Assets:** SVG‑compatible path drawing via Canvas (Android) or Geometry (WPF)
**Icon set (enum in `Icons.kt`):**
`HOME, SERVERS, STATS, PROFILE, POWER, REFRESH, GEAR, CHEVRON, SEARCH, LOGOUT, COPY, TRASH, CHECK, INFO, SHIELD, SUN, MOON, PLUS, GLOBE, BACK, FILE, PASTE, EDIT, BOLT`

**Do not use emoji as icons.** Use the vector icon system.

### Glass Morphism (Use Restrained)

The existing glass effect is preserved and refined:

```
TL→BR gradient: from Palette.glassTop (48% cyan at 50% opacity)
                 to Palette.glassBottom (24% navy at 30% opacity)
Stroke: 1dp, Palette.stroke (7896BE @ 30% opacity in dark, A0A0A0 in light)
Radius: controls 12 (nav), cards 16, nav/list rows 12–14
```

**Rules:**
- Apply only to cards, modals, bottom sheets, and the connect orb
- Never on the main canvas/surface — the canvas is solid `bg0`/`Bg0Color`
- Never as full‑screen backdrop — always a discrete component
- Honour `reduced-motion` preference where the platform exposes it

### Button Variants

| Variant | Background | Text Color | Border | Disabled |
|---|---|---|---|---|
| **Primary** | `Gradient(#0070F3 → #0090FF)` | `on-primary` (#FFFFFF) | None | `bg2` + `muted` text |
| **Secondary** | `bg2` | `text` | 1dp `stroke` | `bg1` + dim text |
| **Ghost** | Transparent | `muted` | None | `bg0` |
| **Danger** | `bg2` with red tint | `error` (#EE5A6A) | None | `bg1` |
| **Outline** | Transparent | `text` | 1dp `stroke-active` | `bg1` + dim |

### Input Variants

| State | Background | Border | Text Color | Placeholder |
|---|---|---|---|---|
| **Normal** | `field-fill` (`#5C03060C`) | 1dp `stroke` (`#7896BE`) | `text` (`#F2F5FA`) | `muted` (`#A8B3C7`) |
| **Focus** | `field-fill` | 1dp `stroke-active` (`#DC0090FF`) | `text` | `dim` (`#8A99B5`) |
| **Error** | `field-fill` | 1dp `red` (`#EE5A6A`) | `error` | `error` |
| **Encoded** | `bg2` with violet tint | `violet` stroke | `muted` | `violet` note |

### Card & Container System

**Primary card:** `GlassCard` with `radius` (20dp), `stroke` (1dp), glass gradient
**Elevated card:** `bg2` surface with `radius` (16dp), optional subtle shadow
**List row:** `bg1` with `radius-sm` (12dp), striped alternate rows optional
**Chip:** Small rounded pill (`radius-xs` 8dp), background `with-accent-40` or `with-accent-100`
**Modal/dialog:** Full‑width, `radius-lg` (24dp), glass gradient, max width 90% screen/window

### Navigation Patterns

**Android bottom navigation (4 tabs):**
- Home (connect orb)
- Servers (profile list)
- Stats (traffic, connection quality)
- Profile (account, settings)

**Windows sidebar navigation:**
- Fixed 232px panel with scroll
- Collapsible to icon-only at narrow widths
- Same 4 sections as Android

**Header (both):**
- Page title 26px semi‑bold
- Secondary actions (search, menu) right-aligned

### Dialogs & Overlays

**Bottom sheet (Android):** Sheet height 68% of screen, drag handle, scrim dismissal
**Standard dialog (WPF):** Owned window, `radius` (20dp), glass gradient, button bar at bottom
**Error/confirmation:** Inline inline with `stateView()` component, accent‑colored CTA

### Animation & Transition Principles

- **Press scale:** 0.96× (Android `pressable()`), 0.97× (WPF button template) — feedback only, never blocks interaction
- **Fade/slide:** Entries/exits use `DecelerateInterpolator(1.6f)` for natural feel
- **Hover highlight:** Windows only — 0.1 step lightening on hover, not on focus (keyboard focus uses `stroke-active`)
- **Reduced motion:** Honor platform preference — suppress non-essential animations, keep functional transitions
- **Ambient background:** The three drifting blobs (already in both codebases) pause when the main UI is not visible

### Accessibility (Both Platforms)

- Contrast: `text`/`bg0` ≥ 7:1 AA; `muted`/`bg1` ≥ 4.5:1 AA in dark theme
- Focus indicator: `stroke-active` (`#DC0090FF`) ring around focused elements, ≥ 3dp apparent width
- Touch targets: Minimum 44dp × 44dp (Android), 48 × 48 effective pixels (Windows)
- Text size: Respects `fontScale` up to 1.5× without layout breakage
- Content descriptions: All interactive elements have meaningful descriptions
- Avoid: Color‑only communication (always pair with icon, text, or state change)
- Reduced‑motion preference respected in both platforms' animation systems

### Light/Dark Behavior

- **Dark theme** (default, both platforms): `bg0` `#05070D`, full palette
- **Light theme** (Android only, toggle in settings): `bg0` `#F8F9FA`, inverted palette (same token names, light values)
- Windows stays in dark mode exclusively — the design system is built for tunnel‑client dark usability
- Token mirroring: Every Android `Palette.kt` token has a corresponding WPF ResourceDictionary key (see `design/DESIGN.md`)

### Screens Redesigned (chronological)

1. **Connect Screen** — main connect/disconnect with orb, quick-connect field, recent profiles
2. **Servers Screen** — profile list with search/filter, category tabs, advanced settings collapsible
3. **Stats Screen** — traffic overview, connection quality, uptime, server performance sparklines
4. **Profile/Settings Screen** — account info, subscription, app settings, advanced engineer fields
5. **Login/Auth Screen** — credential entry, error/success states, QR code for slipnet sharing
6. **Engine Configuration** — Xray, WireGuard, AmneziaWG, SlipNet, Soar, DNS engine specific fields
7. **Share/Export Screen** — QR code, link copy, profile encoding/decoding
8. **About/About Screen** — version, licensing, contact

All screens preserve existing functional capabilities. No business logic is removed or altered. Only visual restyling and navigation improvements.

## Files Modified

- `app/src/main/java/com/tirexnet/app/ui/Palette.kt` — enhanced token values, added light-theme entries
- `app/src/main/java/com/tirexnet/app/ui/Kit.kt` — upgraded all UI helpers to new tokens/sizes
- `app/src/main/java/com/tirexnet/app/ui/Icons.kt` — complete vector icon set, removed emoji fallback
- `app/src/main/java/com/tirexnet/app/ui/GlassNavBar.kt` — restyled to design system
- `app/src/main/java/com/tirexnet/app/ui/Widgets.kt` — updated glass card and state view helpers
- `design/DESIGN.md` — this document

## Screens NOT Changed (functionality preserved)

- Engine logic, VPN protocol handling, encryption, DNS resolution
- Backend API integration (`https://netherrap.extraservices.ir:8444`)
- Authentication flow, account management, subscription workflow
- Profile parsing, config import/export, SlipNet decryption
- Existing services (Xray, WireGuard, AmneziaWG, SlipNet, Soar, DNS tunnels)

## Design Rationale

**Why this direction?** TIREXNET serves technically sophisticated users who need reliable secure connections. The visual language must convey:
- Competence (clean, precise, not decorative)
- Trust (deep navy signals seriousness, not social‑media brightness)
- Performance (cyan/ice accents suggest speed, technology)
- Sophistication (violet as secondary accent, not generic "purple")

**Why not glassmorphism everywhere?** Glass is a surface treatment, not a base. Overusing it erodes hierarchy and makes text harder to read. The canvas remains solid `bg0`; glass is reserved for cards, modals, and the connect orb — exactly where it improves comprehension.

**Why keep the mesh cyan `#38BDF8` restricted?** This accent is the "brand sparkle" — using it sparingly on orb glows and badge highlights makes it feel special when it appears, rather than diluting it as a general UI color.

**Why Segoe UI on Windows?** The existing project already uses Segoe UI; adapting the DS v2 tokens to this family preserves the shared design language without forcing a typeface change that would require broader refactoring.

**Why no light theme on Windows?** Tunnel clients are predominantly used in low‑light environments (night, travel, work‑from‑hotel). A dark‑only UI reduces eye strain and preserves battery on OLED/matrix displays. The light theme is available on Android for users who request it.

---
*This design system is adapted from the Vercel‑inspired DS v2 tokens (see `design/DESIGN.md` original) and enhanced for the premium tunnel client product direction. All token values mirror across Android and WPF unless otherwise noted.*