import XCTest
@testable import TIREXNET

final class LinkParserTests: XCTestCase {
    func testVless() {
        let p = LinkParser.parse("vless://11111111-2222-3333-4444-555555555555@example.com:8443?security=tls#My%20Server")
        XCTAssertEqual(p.count, 1)
        XCTAssertEqual(p[0].host, "example.com")
        XCTAssertEqual(p[0].port, 8443)
        XCTAssertEqual(p[0].name, "My Server")
        XCTAssertEqual(p[0].code, "VL")
    }

    func testVmess() {
        let json = "{\"add\":\"vm.example.org\",\"port\":\"443\",\"ps\":\"Vm\",\"id\":\"x\"}"
        let link = "vmess://" + Data(json.utf8).base64EncodedString()
        let p = LinkParser.parse(link)
        XCTAssertEqual(p.first?.host, "vm.example.org")
        XCTAssertEqual(p.first?.name, "Vm")
    }

    func testShadowsocksSip002() {
        let userinfo = Data("aes-256-gcm:pw".utf8).base64EncodedString()
        let p = LinkParser.parse("ss://\(userinfo)@ss.example.net:8388#SS1")
        XCTAssertEqual(p.first?.host, "ss.example.net")
        XCTAssertEqual(p.first?.port, 8388)
    }

    func testGarbageIsIgnored() {
        XCTAssertTrue(LinkParser.parse("hello world\nhttp://example.com").isEmpty)
    }
}
