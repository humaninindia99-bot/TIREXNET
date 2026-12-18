# TIREXNET Design System v4 — "Paper & Burgundy"

A retro-console identity taken from the HRMP reference: warm grey paper, lighter panels, olive
information boxes, burgundy action buttons, heavy dark borders and almost square corners.
Android tokens: `Palette.kt`. Windows mirrors them in `App.xaml`.

## Colour (paper = default, terminal = dark variant)
| Role | Paper | Terminal |
|---|---|---|
| Page `bg0` | `#CBCCC6` | `#1E1F1C` |
| Panel `bg1` | `#DEDED9` | `#2A2B27` |
| Inset / track `bg2` | `#BDBEB8` | `#363733` |
| Input fill | `#A7A9A4` | `#161714` |
| Olive panel | `#A9AF7C` | `#444A27` |
| Accent (actions, selection, live) | `#8E2554` Burgundy | `#D8568C` Rose |
| Text / muted / dim | `#1A1A1A` / `#404139` / `#62635E` | `#E8E8E2` / `#B3B5AC` / `#878980` |
| Border | `#2E2F2C` (2dp) | `#6A6B63` |
| Quiet divider | `#9C9D96` | `#4A4B45` |
| Success / warning / error | `#2F7D32` / `#A66A00` / `#B3261E` | `#7FD18A` / `#FFB547` / `#FF7A6B` |
Text on accent is white (paper) / near-black (terminal).

## Type
Vazirmatn when bundled, otherwise system sans. Titles bold, labels monospace caps with +0.08em tracking,
numbers/timers/logs monospace.

## Shape & spacing
Radius 3 · 4 · 5 · 6 · 8 dp (everything that used to be a pill is now a 6dp box). Borders 2dp on panels,
buttons, inputs, chips and tiles. Spacing 4 · 8 · 12 · 16 · 20. No shadows, glow, blur or gradients.

## Components
Primary button: burgundy fill, dark border, 52dp. Ghost: border only. Icon button 44dp square.
Selected server / chip: burgundy fill or 2dp burgundy outline. Nav: flat bar, active tab has a tinted bordered box.
Connect dial: tick ring + disc (idle outlined, connecting amber sweep, connected burgundy disc with white power glyph).

## Icons
24-unit grid, 1.9 stroke, round caps and joins, drawn centred (`Icons.kt`). 24 icons: home, servers, stats,
profile, power, refresh, sliders (settings), chevron, search, logout, copy, trash, check, info, shield, sun, moon,
plus, globe, back, file, paste, edit, bolt.

## Motion & accessibility
120–180ms press scale; all loops stop when the system "remove animations" is on. Touch targets ≥ 44dp; text AA+ on both variants.
