import SwiftUI

struct HomeView: View {
    @EnvironmentObject var store: Store
    @Environment(\.palette) private var p
    @State private var showInfo = false

    var body: some View {
        PageScroll(title: "TIREXNET") {
            Card(padding: 20) {
                VStack(spacing: 14) {
                    HStack { Chip(text: "OFFLINE", tone: p.dim); Spacer() }
                    Button { showInfo = true } label: {
                        ZStack {
                            Circle().fill(p.bg1).frame(width: 176, height: 176)
                            Circle().stroke(p.stroke, lineWidth: 4).frame(width: 176, height: 176)
                            Image(systemName: "power").font(.system(size: 64, weight: .semibold)).foregroundColor(p.text)
                        }
                    }
                    .buttonStyle(.plain)
                    Text("Start your connection").font(.system(size: 22, weight: .bold)).foregroundColor(p.text)
                    Text(store.selected == nil ? "Add or select a server to begin." : "Selected: \(store.selected!.name)")
                        .font(.system(size: 13)).foregroundColor(p.muted).multilineTextAlignment(.center)
                    Text("TUNNEL ENGINE NOT INCLUDED IN THIS BUILD").font(Fonts.mono(10)).foregroundColor(p.amber)
                }
                .frame(maxWidth: .infinity)
            }

            Card {
                VStack(alignment: .leading, spacing: 10) {
                    Overline(text: "Selected server")
                    if let s = store.selected {
                        HStack(spacing: 12) {
                            ProtocolBadge(code: s.code, selected: true)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(s.name).font(.system(size: 16, weight: .bold)).foregroundColor(p.text)
                                Text("\(s.proto.uppercased()) · \(s.endpoint)").font(.system(size: 12)).foregroundColor(p.muted)
                            }
                        }
                    } else {
                        Text("No profile selected. Open Servers to add one.").font(.system(size: 13)).foregroundColor(p.muted)
                    }
                }
            }
        }
        .alert("Tunnel engine", isPresented: $showInfo) {
            Button("OK", role: .cancel) {}
        } message: {
            Text("This iOS build manages your servers and account, but it does not start a VPN tunnel yet. A real tunnel needs an iOS Network Extension (Apple Developer Program) and an iOS build of the Xray core. Use the Android, Windows, Linux or macOS app to connect.")
        }
    }
}
