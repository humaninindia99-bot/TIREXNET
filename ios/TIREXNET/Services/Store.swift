import Foundation
import Network

/// App state: profiles + session in the Keychain, theme in UserDefaults.
@MainActor
final class Store: ObservableObject {
    @Published var profiles: [Profile] = []
    @Published var selectedId: String = ""
    @Published var pings: [String: Int] = [:]   // ms, -1 = unreachable
    @Published var sessions: [String: String] = [:]   // panel -> token
    @Published var usernames: [String: String] = [:]
    @Published var dark: Bool { didSet { UserDefaults.standard.set(dark, forKey: "dark") } }

    private let api = ApiClient()

    init() {
        dark = UserDefaults.standard.bool(forKey: "dark")
        if let d = Keychain.get("profiles"), let p = try? JSONDecoder().decode([Profile].self, from: d) { profiles = p }
        if let d = Keychain.get("sessions"), let s = try? JSONDecoder().decode([String: String].self, from: d) { sessions = s }
        if let d = Keychain.get("usernames"), let s = try? JSONDecoder().decode([String: String].self, from: d) { usernames = s }
        selectedId = UserDefaults.standard.string(forKey: "selected") ?? profiles.first?.id ?? ""
        if !profiles.contains(where: { $0.id == selectedId }) { selectedId = profiles.first?.id ?? "" }
    }

    var selected: Profile? { profiles.first { $0.id == selectedId } }

    private func persist() {
        if let d = try? JSONEncoder().encode(profiles) { Keychain.set(d, for: "profiles") }
        if let d = try? JSONEncoder().encode(sessions) { Keychain.set(d, for: "sessions") }
        if let d = try? JSONEncoder().encode(usernames) { Keychain.set(d, for: "usernames") }
        UserDefaults.standard.set(selectedId, forKey: "selected")
    }

    func select(_ p: Profile) { selectedId = p.id; persist() }

    /// Returns how many new profiles were added.
    @discardableResult
    func importText(_ text: String) -> Int {
        var added = 0
        for p in LinkParser.parse(text) where !profiles.contains(where: { $0.raw == p.raw }) {
            profiles.append(p); added += 1
        }
        if selectedId.isEmpty { selectedId = profiles.first?.id ?? "" }
        persist()
        return added
    }

    func remove(_ p: Profile) {
        guard !p.readOnly else { return }
        profiles.removeAll { $0.id == p.id }
        if selectedId == p.id { selectedId = profiles.first?.id ?? "" }
        persist()
    }

    func rename(_ p: Profile, to name: String) {
        guard !p.readOnly, let i = profiles.firstIndex(where: { $0.id == p.id }) else { return }
        profiles[i].name = name
        persist()
    }

    // MARK: account

    func signIn(username: String, password: String, panel: String) async throws {
        let token = try await api.login(username: username, password: password, panel: panel)
        sessions[panel] = token
        usernames[panel] = username
        persist()
        try await sync(panel: panel)
    }

    func sync(panel: String) async throws {
        guard let token = sessions[panel] else { return }
        do {
            let fresh = try await api.configs(token: token, panel: panel)
            profiles.removeAll { $0.source == panel }
            profiles.append(contentsOf: fresh)
            if !profiles.contains(where: { $0.id == selectedId }) { selectedId = profiles.first?.id ?? "" }
            persist()
        } catch ApiError.http(let code) where code == 401 {
            sessions[panel] = nil
            persist()
            throw ApiError.http(401)
        }
    }

    func account(panel: String) async throws -> AccountInfo? {
        guard let token = sessions[panel] else { return nil }
        return try await api.account(token: token)
    }

    func signOut(panel: String) async {
        if let t = sessions[panel] { await api.logout(token: t) }
        sessions[panel] = nil
        usernames[panel] = nil
        profiles.removeAll { $0.source == panel }
        if !profiles.contains(where: { $0.id == selectedId }) { selectedId = profiles.first?.id ?? "" }
        persist()
    }

    // MARK: ping (TCP connect time; does not prove the proxy works)

    func pingAll() async {
        for p in profiles where p.port > 0 {
            let ms = await Self.tcpPing(host: p.host, port: p.port)
            pings[p.id] = ms
        }
    }

    nonisolated static func tcpPing(host: String, port: Int) async -> Int {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: port)) else { return -1 }
        return await withCheckedContinuation { cont in
            let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
            let start = Date()
            var done = false
            let finish: (Int) -> Void = { value in
                if done { return }
                done = true
                conn.cancel()
                cont.resume(returning: value)
            }
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready: finish(max(1, Int(Date().timeIntervalSince(start) * 1000)))
                case .failed, .cancelled: finish(-1)
                default: break
                }
            }
            conn.start(queue: .global())
            DispatchQueue.global().asyncAfter(deadline: .now() + 3) { finish(-1) }
        }
    }
}
