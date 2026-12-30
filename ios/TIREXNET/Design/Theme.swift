import SwiftUI

/// Light "Paper & Burgundy" and dark "Terminal" palettes — the same tokens as Android Palette.kt, the Windows ThemeManager and the desktop app.
struct Palette {
    let dark: Bool

    private func pick(_ light: UInt32, _ dark: UInt32) -> Color { Color(hex: self.dark ? dark : light) }

    var bg0: Color { pick(0xCBCCC6, 0x1E1F1C) }
    var bg1: Color { pick(0xDEDED9, 0x2A2B27) }
    var bg2: Color { pick(0xBDBEB8, 0x363733) }
    var accent: Color { pick(0x8E2554, 0xD8568C) }
    var olive: Color { pick(0xA9AF7C, 0x56661F) }
    var mint: Color { pick(0x2F7D32, 0x6CC070) }
    var amber: Color { pick(0xA66A00, 0xE0A030) }
    var red: Color { pick(0xB3261E, 0xFF6B5E) }
    var text: Color { pick(0x1A1A1A, 0xECECE6) }
    var muted: Color { pick(0x404139, 0xB9BAB2) }
    var dim: Color { pick(0x62635E, 0x8E8F88) }
    var onAccent: Color { pick(0xFFFFFF, 0x1A1A1A) }
    var stroke: Color { pick(0x2E2F2C, 0x6E6F67) }
    var field: Color { pick(0xA7A9A4, 0x3A3B36) }
}

extension Color {
    init(hex: UInt32) {
        self.init(.sRGB,
                  red: Double((hex >> 16) & 0xFF) / 255,
                  green: Double((hex >> 8) & 0xFF) / 255,
                  blue: Double(hex & 0xFF) / 255,
                  opacity: 1)
    }
}

private struct PaletteKey: EnvironmentKey { static let defaultValue = Palette(dark: false) }
extension EnvironmentValues {
    var palette: Palette {
        get { self[PaletteKey.self] }
        set { self[PaletteKey.self] = newValue }
    }
}

enum Fonts {
    static func mono(_ size: CGFloat, bold: Bool = true) -> Font {
        .system(size: size, weight: bold ? .bold : .regular, design: .monospaced)
    }
}
