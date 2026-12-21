import Foundation

/// Reads the display fields (name, protocol, host, port) of share links. The full link is kept verbatim in `raw`,
/// so a tunnel engine added later parses it itself. Secrets are never shown in the UI.
enum LinkParser {
    static func parse(_ text: String) -> [Profile] {
        text.split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .compactMap(parseOne)
    }

    static func parseOne(_ line: String) -> Profile? {
        guard let schemeEnd = line.range(of: "://") else { return nil }
        let scheme = line[..<schemeEnd.lowerBound].lowercased()
        switch scheme {
        case "vless", "trojan": return parseUrlStyle(line, proto: scheme)
        case "vmess": return parseVmess(line)
        case "ss": return parseShadowsocks(line)
        default: return nil
        }
    }

    private static func parseUrlStyle(_ line: String, proto: String) -> Profile? {
        guard let c = URLComponents(string: line), let host = c.host, !host.isEmpty else { return nil }
        let port = c.port ?? 443
        let name = (c.fragment?.removingPercentEncoding).flatMap { $0.isEmpty ? nil : $0 } ?? "\(proto.uppercased()) \(host)"
        return Profile(name: name, proto: proto, host: host, port: port, raw: line)
    }

    private static func parseVmess(_ line: String) -> Profile? {
        let body = String(line.dropFirst("vmess://".count))
        guard let data = decodeBase64(body),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let host = obj["add"] as? String, !host.isEmpty else { return nil }
        let portValue = obj["port"]
        let port = (portValue as? Int) ?? Int((portValue as? String) ?? "") ?? 443
        let ps = (obj["ps"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "VMESS \(host)"
        return Profile(name: ps, proto: "vmess", host: host, port: port, raw: line)
    }

    private static func parseShadowsocks(_ line: String) -> Profile? {
        var rest = String(line.dropFirst("ss://".count))
        var name: String?
        if let hash = rest.firstIndex(of: "#") {
            name = String(rest[rest.index(after: hash)...]).removingPercentEncoding
            rest = String(rest[..<hash])
        }
        if let q = rest.firstIndex(of: "?") { rest = String(rest[..<q]) }
        var hostPort = ""
        if let at = rest.lastIndex(of: "@") {
            hostPort = String(rest[rest.index(after: at)...])
        } else if let data = decodeBase64(rest), let decoded = String(data: data, encoding: .utf8), let at = decoded.lastIndex(of: "@") {
            hostPort = String(decoded[decoded.index(after: at)...])
        }
        guard let colon = hostPort.lastIndex(of: ":"), let port = Int(hostPort[hostPort.index(after: colon)...]) else { return nil }
        let host = String(hostPort[..<colon]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        guard !host.isEmpty else { return nil }
        return Profile(name: (name?.isEmpty == false ? name! : "SS \(host)"), proto: "shadowsocks", host: host, port: port, raw: line)
    }

    static func decodeBase64(_ s: String) -> Data? {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        t = t.trimmingCharacters(in: .whitespacesAndNewlines)
        while t.count % 4 != 0 { t += "=" }
        return Data(base64Encoded: t)
    }
}
