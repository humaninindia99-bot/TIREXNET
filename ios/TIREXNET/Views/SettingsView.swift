import SwiftUI

struct SettingsView: View {
    @EnvironmentObject var store: Store
    @Environment(\.palette) private var p

    var body: some View {
        PageScroll(title: "Settings") {
            Card(padding: 18) {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Appearance").font(.system(size: 16, weight: .bold)).foregroundColor(p.text)
                    Toggle("Dark theme", isOn: $store.dark).tint(p.accent).foregroundColor(p.text)
                }
            }
            Card(padding: 18) {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Data & privacy").font(.system(size: 16, weight: .bold)).foregroundColor(p.text)
                    Text("Servers and your panel sign-in are stored in the iOS Keychain on this device only. Nothing is sent to the developers.")
                        .font(.system(size: 12)).foregroundColor(p.muted)
                }
            }
            Card(padding: 18) {
                VStack(alignment: .leading, spacing: 8) {
                    Text("About").font(.system(size: 16, weight: .bold)).foregroundColor(p.text)
                    Text("TIREXNET for iOS (preview) — server list and account only. The VPN tunnel needs a Network Extension and is not included yet.")
                        .font(.system(size: 12)).foregroundColor(p.muted)
                    Link("Developer channel (t.me/TirexNet)", destination: URL(string: "https://t.me/TirexNet")!).foregroundColor(p.accent)
                }
            }
        }
    }
}
