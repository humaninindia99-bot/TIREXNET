import SwiftUI

struct AccountView: View {
    @EnvironmentObject var store: Store
    @Environment(\.palette) private var p
    @State private var panel = ApiClient.pasarGuard
    @State private var user = ""
    @State private var pass = ""
    @State private var message = ""
    @State private var info: AccountInfo?
    @State private var busy = false

    var body: some View {
        PageScroll(title: "Account") {
            Text("Sign in to your TIREXNET subscription to load your servers automatically.")
                .font(.system(size: 13)).foregroundColor(p.muted)
            Card(padding: 18) {
                VStack(alignment: .leading, spacing: 10) {
                    Overline(text: "Panel")
                    HStack(spacing: 8) {
                        Button("PasarGuard · Xray") { panel = ApiClient.pasarGuard; info = nil; message = "" }
                            .buttonStyle(FlatButtonStyle(kind: panel == ApiClient.pasarGuard ? .primary : .ghost))
                        Button("AliPanel · WG") { panel = ApiClient.aliPanel; info = nil; message = "" }
                            .buttonStyle(FlatButtonStyle(kind: panel == ApiClient.aliPanel ? .primary : .ghost))
                    }
                    if store.sessions[panel] == nil {
                        TextField("Username", text: $user).flatField().textContentType(.username)
                        SecureField("Password", text: $pass).flatField().textContentType(.password)
                        Button(busy ? "Signing in…" : "Sign in") { signIn() }
                            .buttonStyle(FlatButtonStyle(kind: .primary)).disabled(busy)
                    } else {
                        Text("Signed in as \(store.usernames[panel] ?? "")").font(.system(size: 14, weight: .bold)).foregroundColor(p.mint)
                        if let i = info {
                            Text("Subscription: \(i.status)\nUsage: \(fmt(i.used)) of \(i.limit > 0 ? fmt(i.limit) : "unlimited")\nExpires: \(i.expire.isEmpty ? "no expiry date" : i.expire)")
                                .font(.system(size: 13)).foregroundColor(p.text)
                        }
                        HStack(spacing: 8) {
                            Button("Refresh") { refresh() }.buttonStyle(FlatButtonStyle(kind: .primary)).disabled(busy)
                            Button("Sign out") { Task { await store.signOut(panel: panel); info = nil; message = "Signed out." } }
                                .buttonStyle(FlatButtonStyle())
                        }
                    }
                    if !message.isEmpty { Text(message).font(.system(size: 12)).foregroundColor(p.muted) }
                }
            }
        }
        .onAppear { if store.sessions[panel] != nil { refresh() } }
    }

    private func fmt(_ b: Int64) -> String { ByteCountFormatter.string(fromByteCount: b, countStyle: .binary) }

    private func signIn() {
        let u = user.trimmingCharacters(in: .whitespaces)
        guard !u.isEmpty, !pass.isEmpty else { message = "Enter your username and password."; return }
        busy = true; message = "Signing in…"
        Task {
            defer { busy = false }
            do {
                try await store.signIn(username: u, password: pass, panel: panel)
                pass = ""
                message = "Signed in. Servers synced."
                info = try? await store.account(panel: panel)
            } catch let e as ApiError { message = e.localizedDescription }
            catch { message = "Could not reach the server. Check your internet connection." }
        }
    }

    private func refresh() {
        busy = true; message = "Syncing…"
        Task {
            defer { busy = false }
            do {
                try await store.sync(panel: panel)
                info = try await store.account(panel: panel)
                message = "Servers synced."
            } catch ApiError.http(let c) where c == 401 { message = "Your session expired. Please sign in again." }
            catch let e as ApiError { message = e.localizedDescription }
            catch { message = "Could not reach the server. Check your internet connection." }
        }
    }
}
