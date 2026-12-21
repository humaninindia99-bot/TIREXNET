import SwiftUI
import UIKit

struct ServersView: View {
    @EnvironmentObject var store: Store
    @Environment(\.palette) private var p
    @State private var message = ""
    @State private var renaming: Profile?
    @State private var newName = ""
    @State private var pinging = false

    var body: some View {
        PageScroll(title: "Servers") {
            HStack(spacing: 8) {
                Button("Paste") { paste() }.buttonStyle(FlatButtonStyle(kind: .primary))
                Button(pinging ? "Testing…" : "Ping all") { Task { pinging = true; await store.pingAll(); pinging = false } }
                    .buttonStyle(FlatButtonStyle()).disabled(pinging)
            }
            if !message.isEmpty { Text(message).font(.system(size: 12)).foregroundColor(p.muted) }

            if store.profiles.isEmpty {
                Text("No servers yet. Copy a vless://, vmess://, trojan:// or ss:// link and tap Paste, or sign in on the Account tab.")
                    .font(.system(size: 13)).foregroundColor(p.muted)
            }
            ForEach(store.profiles) { prof in row(prof) }
        }
        .alert("Rename", isPresented: Binding(get: { renaming != nil }, set: { if !$0 { renaming = nil } })) {
            TextField("Name", text: $newName)
            Button("Cancel", role: .cancel) {}
            Button("Save") { if let r = renaming, !newName.trimmingCharacters(in: .whitespaces).isEmpty { store.rename(r, to: newName) } }
        }
    }

    private func paste() {
        guard let text = UIPasteboard.general.string, !text.isEmpty else { message = "The clipboard has no text."; return }
        let n = store.importText(text)
        message = n > 0 ? "Imported \(n) server(s)." : "No new server was found in the clipboard."
    }

    private func pingText(_ prof: Profile) -> (String, Color) {
        guard let ms = store.pings[prof.id] else { return ("—", p.dim) }
        if ms < 0 { return ("FAIL", p.red) }
        return ("\(ms) ms", ms < 250 ? p.mint : (ms < 700 ? p.amber : p.red))
    }

    private func row(_ prof: Profile) -> some View {
        let selected = prof.id == store.selectedId
        let ping = pingText(prof)
        return Button { store.select(prof) } label: {
            HStack(spacing: 12) {
                ProtocolBadge(code: prof.code, selected: selected)
                VStack(alignment: .leading, spacing: 2) {
                    Text(prof.name).font(.system(size: 15, weight: .bold)).foregroundColor(p.text).lineLimit(1)
                    Text("\(prof.proto.uppercased()) · \(prof.endpoint)").font(.system(size: 11)).foregroundColor(p.muted).lineLimit(1)
                }
                Spacer()
                Chip(text: ping.0, tone: ping.1)
            }
            .padding(10)
            .background(selected ? p.bg2 : p.bg1)
            .overlay(RoundedRectangle(cornerRadius: 6).stroke(selected ? p.accent : p.stroke, lineWidth: 2))
            .clipShape(RoundedRectangle(cornerRadius: 6))
        }
        .buttonStyle(.plain)
        .contextMenu {
            if !prof.readOnly {
                Button("Rename") { newName = prof.name; renaming = prof }
                Button("Delete", role: .destructive) { store.remove(prof) }
            }
        }
    }
}
