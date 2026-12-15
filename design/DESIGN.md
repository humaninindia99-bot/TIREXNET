# TIREXNET Design System — source of truth

Brand reference: **Vercel-inspired** (VoltAgent/awesome-design-md,
`design-md/vercel/DESIGN.md`), adapted in place for a dark tunnel client.
Guidance: Taste Skill (`design-taste-frontend`) + Anthropic `frontend-design`
(direction before code, anti-generic rules) + Vercel Web Design Guidelines
(checklist applied to desktop/mobile UX: contrast AA, targets ≥44px/dp48,
visible focus, labelled controls, reduced motion).

One token system drives Android (`ui/Palette.kt`, programmatic Views — no
Compose in this project) and Windows WPF (`App.xaml` ResourceDictionary).
Same keys, same values. Do not introduce a second theme.

## Locked tokens (DS v2)

| Token | Dark | Light (Android) | WPF key |
|---|---|---|---|
| bg0 / canvas | `#05070D` | `#FFFFFF` | `Bg0Color` |
| bg1 / canvas-soft | `#0A0F1A` | `#FAFAFA` | `Bg1Color` |
| bg2 / raised | `#111827` | `#F0F2F5` | `Bg2Color` |
| accent (primary) | `#0070F3` | `#0070F3` | `BlueColor` |
| accent-2 (mesh) | `#38BDF8` | `#0070F3` | `CyanColor` |
| ice | `#7DD3FC` | `#0761D1` | `IceColor` |
| violet | `#7928CA` | `#7928CA` | `VioletColor` |
| success | `#34CA97` | `#169E6F` | `MintColor` |
| warning | `#F5A623` | `#AB570A` | `AmberColor` |
| error | `#EE5A6A` | `#C50000` | `RedColor` |
| text | `#F2F5FA` | `#171717` | `TextBrush` |
| muted | `#A8B3C7` | `#4D4D4D` | `MutedBrush` |
| dim | `#8A99B5` | `#666666` | `DimBrush` |

- Primary gradient (buttons): `#0070F3 → #0090FF` (legible with white text;
  the bright mesh cyan `#00DFD8` is reserved for decorative orb/badge glows).
- Glass: TL→BR gradient, hairline stroke (`#7896BE` @30% dark), radius:
  controls 12, cards 16, nav/list rows 12–14 (existing templates).
- Typography: platform sans (Android `sans-serif` medium/bold via `tv()`;
  WPF Segoe UI family), mono for endpoints/captions. Page title 26,
  card title 15, body 13–14, caption 12, overline 11 (WPF styles).
- Spacing: 8px base grid; screen padding 20–24; card padding 16–18.
- Motion: press-scale 0.96 (Android `pressable()`, WPF button template),
  hover highlight; honor reduced-motion where the platform exposes it.
- Contrast: text/muted/dim meet AA on their surfaces in both themes;
  warning/error use the deep ramp in light theme.

## Product rules encoded in UI
Panel/subscription profiles: protected, non-editable. Pasted profiles:
editable field editor (Android-style). SlipNet stays in-app
(`slipnet-enc://` decrypt in place). No OpenVPN surface anywhere.
Engines (Xray, WireGuard, AmneziaWG, SlipNet, Soar, DNS tunnels) unchanged.
