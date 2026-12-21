import Foundation

struct Profile: Codable, Identifiable, Equatable {
    var id: String = UUID().uuidString
    var name: String
    var proto: String          // vless, vmess, trojan, shadowsocks
    var host: String
    var port: Int
    var raw: String
    var source: String = "local"   // local, pasarguard, alipanel
    var readOnly: Bool = false

    var code: String {
        switch proto {
        case "vless": return "VL"
        case "vmess": return "VM"
        case "trojan": return "TR"
        case "shadowsocks": return "SS"
        case "wireguard": return "WG"
        default: return "TX"
        }
    }

    var endpoint: String { port > 0 ? "\(host):\(port)" : host }
    var sourceLabel: String { source == "pasarguard" ? "PasarGuard" : (source == "alipanel" ? "AliPanel" : "Local") }
}
