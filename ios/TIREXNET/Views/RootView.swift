import SwiftUI

enum Tab: String, CaseIterable {
    case home = "Home", servers = "Servers", account = "Account", settings = "Settings"
    var icon: String {
        switch self {
        case .home: return "house"
        case .servers: return "list.bullet.rectangle"
        case .account: return "person"
        case .settings: return "gearshape"
        }
    }
}

struct RootView: View {
    @Environment(\.palette) private var p
    @State private var tab: Tab = .home

    var body: some View {
        VStack(spacing: 0) {
            Group {
                switch tab {
                case .home: HomeView()
                case .servers: ServersView()
                case .account: AccountView()
                case .settings: SettingsView()
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            HStack {
                ForEach(Tab.allCases, id: \.self) { t in
                    Button { tab = t } label: {
                        VStack(spacing: 3) {
                            Image(systemName: t.icon).font(.system(size: 19, weight: .semibold))
                            Text(t.rawValue.uppercased()).font(Fonts.mono(9))
                        }
                        .foregroundColor(tab == t ? p.onAccent : p.text)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 8)
                        .background(tab == t ? p.accent : Color.clear)
                        .overlay(RoundedRectangle(cornerRadius: 4).stroke(tab == t ? p.stroke : Color.clear, lineWidth: 2))
                        .clipShape(RoundedRectangle(cornerRadius: 4))
                    }
                }
            }
            .padding(8)
            .background(p.bg1)
            .overlay(Rectangle().fill(p.stroke).frame(height: 2), alignment: .top)
        }
        .background(p.bg0.ignoresSafeArea())
    }
}

struct PageScroll<Content: View>: View {
    let title: String
    @ViewBuilder var content: () -> Content
    @Environment(\.palette) private var p
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text(title).font(.system(size: 28, weight: .bold)).foregroundColor(p.text)
                content()
            }
            .padding(16)
        }
        .background(p.bg0.ignoresSafeArea())
    }
}
