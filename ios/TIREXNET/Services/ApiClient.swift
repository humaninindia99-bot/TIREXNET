import Foundation

struct AccountInfo {
    var username = ""
    var status = ""
    var used: Int64 = 0
    var limit: Int64 = 0
    var expire = ""
}

enum ApiError: LocalizedError {
    case http(Int)
    case invalid
    var errorDescription: String? {
        switch self {
        case .http(let c) where c == 401 || c == 403: return "The username or password is not correct."
        case .http(let c): return "The server answered with an error (\(c)). Try again later."
        case .invalid: return "The server returned an unexpected response."
        }
    }
}

/// Same endpoints as the Android and Windows apps. :8444 is the nginx TLS vhost in front of the API (:443 belongs to Xray).
struct ApiClient {
    static let baseURL = "https://netherrap.extraservices.ir:8444"
    static let pasarGuard = "pasarguard"
    static let aliPanel = "alipanel"

    private func send(_ method: String, _ path: String, token: String?, body: [String: Any]? = nil) async throws -> [String: Any] {
        guard let url = URL(string: Self.baseURL + path) else { throw ApiError.invalid }
        var req = URLRequest(url: url, timeoutInterval: 15)
        req.httpMethod = method
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let token { req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        if let body {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
        }
        let (data, resp) = try await URLSession.shared.data(for: req)
        guard let http = resp as? HTTPURLResponse else { throw ApiError.invalid }
        guard (200..<300).contains(http.statusCode) else { throw ApiError.http(http.statusCode) }
        guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw ApiError.invalid }
        return obj
    }

    func login(username: String, password: String, panel: String) async throws -> String {
        let r = try await send("POST", "/api/login", token: nil, body: ["username": username, "password": password, "panel": panel])
        guard let t = r["token"] as? String, !t.isEmpty else { throw ApiError.invalid }
        return t
    }

    func account(token: String) async throws -> AccountInfo {
        let r = try await send("GET", "/api/me", token: token)
        let sub = r["subscription"] as? [String: Any] ?? [:]
        func num(_ v: Any?) -> Int64 {
            if let n = v as? NSNumber { return n.int64Value }
            if let s = v as? String, let d = Double(s) { return Int64(d) }
            return 0
        }
        return AccountInfo(username: r["username"] as? String ?? "Account",
                           status: sub["status"] as? String ?? "Unknown",
                           used: num(sub["usedTraffic"]), limit: num(sub["dataLimit"]),
                           expire: sub["expire"].map { "\($0)" } ?? "")
    }

    func configs(token: String, panel: String) async throws -> [Profile] {
        let r = try await send("GET", "/api/me/configs", token: token)
        guard let arr = (r["configs"] ?? r["profiles"] ?? r["items"]) as? [Any] else { throw ApiError.invalid }
        var out: [Profile] = []
        for item in arr {
            var raw = ""
            var name = ""
            if let s = item as? String { raw = s }
            else if let o = item as? [String: Any] {
                for k in ["config", "uri", "raw", "content", "link"] { if let s = o[k] as? String, !s.isEmpty { raw = s; break } }
                for k in ["name", "remark", "remarks", "title"] { if let s = o[k] as? String, !s.isEmpty { name = s; break } }
            }
            raw = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if raw.isEmpty { continue }
            var parsed = LinkParser.parse(raw)
            if parsed.isEmpty, raw.contains("[Interface]") {
                // WireGuard config from AliPanel: shown in the list, run by the Android / Windows apps.
                let ep = raw.components(separatedBy: .newlines).first { $0.lowercased().hasPrefix("endpoint") }?
                    .split(separator: "=", maxSplits: 1).last.map { String($0).trimmingCharacters(in: .whitespaces) } ?? ""
                let parts = ep.split(separator: ":")
                let host = parts.dropLast().joined(separator: ":")
                parsed = [Profile(name: name.isEmpty ? "WireGuard \(host)" : name, proto: "wireguard", host: host, port: Int(parts.last ?? "") ?? 0, raw: raw)]
            }
            for var p in parsed {
                p.source = panel
                p.readOnly = true
                if !name.isEmpty { p.name = name }
                out.append(p)
            }
        }
        return out
    }

    func logout(token: String) async {
        _ = try? await send("POST", "/api/logout", token: token, body: [:])
    }
}
