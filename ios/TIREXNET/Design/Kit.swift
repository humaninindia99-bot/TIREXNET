import SwiftUI

/// Flat widgets: 2pt ink outline, 3–8pt radii, monospace caps labels.
struct Card<Content: View>: View {
    @Environment(\.palette) private var p
    var padding: CGFloat = 16
    @ViewBuilder var content: () -> Content

    var body: some View {
        content()
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(p.bg1)
            .overlay(RoundedRectangle(cornerRadius: 8).stroke(p.stroke, lineWidth: 2))
            .clipShape(RoundedRectangle(cornerRadius: 8))
    }
}

struct Overline: View {
    @Environment(\.palette) private var p
    let text: String
    var body: some View {
        Text(text.uppercased()).font(Fonts.mono(11)).foregroundColor(p.dim)
    }
}

struct Chip: View {
    let text: String
    let tone: Color
    var body: some View {
        Text(text)
            .font(Fonts.mono(11))
            .foregroundColor(tone)
            .padding(.horizontal, 10).padding(.vertical, 3)
            .background(tone.opacity(0.14))
            .overlay(RoundedRectangle(cornerRadius: 4).stroke(tone.opacity(0.6), lineWidth: 2))
            .clipShape(RoundedRectangle(cornerRadius: 4))
    }
}

enum BtnKind { case primary, ghost, danger }

struct FlatButtonStyle: ButtonStyle {
    @Environment(\.palette) private var p
    var kind: BtnKind = .ghost

    func makeBody(configuration: Configuration) -> some View {
        let fg: Color = kind == .primary ? p.onAccent : (kind == .danger ? p.red : p.text)
        let bg: Color = kind == .primary ? p.accent : (kind == .danger ? p.red.opacity(0.15) : p.text.opacity(0.08))
        return configuration.label
            .font(.system(size: 14, weight: .semibold))
            .foregroundColor(fg)
            .padding(.horizontal, 16).padding(.vertical, 10)
            .background(bg)
            .overlay(RoundedRectangle(cornerRadius: 4).stroke(kind == .danger ? p.red : p.stroke, lineWidth: 2))
            .clipShape(RoundedRectangle(cornerRadius: 4))
            .opacity(configuration.isPressed ? 0.8 : 1)
    }
}

struct FlatField: ViewModifier {
    @Environment(\.palette) private var p
    func body(content: Content) -> some View {
        content
            .padding(10)
            .background(p.field)
            .foregroundColor(p.text)
            .overlay(RoundedRectangle(cornerRadius: 4).stroke(p.stroke, lineWidth: 2))
            .clipShape(RoundedRectangle(cornerRadius: 4))
            .autocapitalization(.none)
            .disableAutocorrection(true)
    }
}
extension View { func flatField() -> some View { modifier(FlatField()) } }

struct ProtocolBadge: View {
    @Environment(\.palette) private var p
    let code: String
    var selected: Bool = false
    var body: some View {
        Text(code)
            .font(Fonts.mono(12))
            .foregroundColor(selected ? p.onAccent : p.text)
            .frame(width: 40, height: 40)
            .background(Circle().fill(selected ? p.accent : p.bg2))
            .overlay(Circle().stroke(p.stroke, lineWidth: 2))
    }
}
