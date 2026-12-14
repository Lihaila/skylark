import XCTest
@testable import Skylark

/// Routing decisions in the generated sing-box config.
final class ConfigBuilderTests: XCTestCase {
    private let node = Node(name: "LA", outbound: #"{"type":"trojan","server":"t.example","server_port":443,"password":"x","tls":{"enabled":true}}"#)

    private func build(_ change: (inout AppState) -> Void = { _ in }) throws -> [String: Any] {
        var s = AppState()
        s.nodes = [node]
        s.selectedId = node.id
        s.settings.homeCountry = "JP"   // deterministic, independent of the simulator's region
        change(&s)
        let text = ConfigBuilder.build(s)
        return try XCTUnwrap((try JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any])
    }
    private func route(_ c: [String: Any]) -> [String: Any] { c["route"] as? [String: Any] ?? [:] }
    private func rules(_ c: [String: Any]) -> [[String: Any]] { route(c)["rules"] as? [[String: Any]] ?? [] }

    func testSmartModeSendsHomeCountryDirect() throws {
        let c = try build()
        XCTAssertEqual(route(c)["final"] as? String, "proxy")
        XCTAssertTrue(rules(c).contains { ($0["domain_suffix"] as? [String]) == [".jp"] && $0["outbound"] as? String == "direct" })
        let outbounds = c["outbounds"] as? [[String: Any]] ?? []
        XCTAssertEqual(outbounds.first?["tag"] as? String, "proxy")
        XCTAssertEqual(outbounds.first?["type"] as? String, "trojan")
    }

    func testUnitedKingdomUsesUkDomain() throws {
        let c = try build { $0.settings.homeCountry = "GB" }
        XCTAssertTrue(rules(c).contains { ($0["domain_suffix"] as? [String]) == [".uk"] })
    }

    func testDefaultHasNoCountryBypass() throws {
        let c = try build { $0.settings.homeCountry = "" }
        XCTAssertEqual(route(c)["final"] as? String, "proxy")
        XCTAssertFalse(rules(c).contains { $0["domain_suffix"] != nil || $0["rule_set"] != nil })
        let sets = (route(c)["rule_set"] as? [[String: Any]] ?? [])
        XCTAssertTrue(sets.isEmpty)
    }

    func testChinaDirectCountryAddsBundledRuleSets() throws {
        let c = try build { $0.settings.homeCountry = "CN" }
        let sets = (route(c)["rule_set"] as? [[String: Any]] ?? []).compactMap { $0["tag"] as? String }
        XCTAssertTrue(sets.contains("geosite-cn") && sets.contains("geoip-cn"))
        XCTAssertFalse(rules(c).contains { ($0["domain_suffix"] as? [String]) == [".cn"] })
        XCTAssertTrue(rules(c).contains { ($0["domain_suffix"] as? [String])?.contains("wechatos.net") == true && $0["outbound"] as? String == "direct" })
        let dnsServers = (c["dns"] as? [String: Any])?["servers"] as? [[String: Any]] ?? []
        let directDns = dnsServers.first { $0["tag"] as? String == "dns-direct" }
        XCTAssertEqual(directDns?["server"] as? String, "223.5.5.5", "CN direct country should default direct DNS to Alibaba DNS")
    }

    func testChinaDirectDnsMigrationAndCustomization() throws {
        // Legacy v1.1.2 CN user with uncustomized 1.1.1.1 upgrades automatically to 223.5.5.5.
        let legacyCn = Data(#"{"homeCountry":"CN","directDns":"1.1.1.1"}"#.utf8)
        let s1 = try JSONDecoder().decode(Settings.self, from: legacyCn)
        XCTAssertEqual(s1.directDns, "223.5.5.5")
        XCTAssertFalse(s1.directDnsCustomized)

        // Switching country updates uncustomized direct DNS automatically.
        var s2 = s1
        s2.setHomeCountry("US")
        XCTAssertEqual(s2.directDns, "1.1.1.1")
        s2.setHomeCountry("CN")
        XCTAssertEqual(s2.directDns, "223.5.5.5")

        // User-customized DNS is always preserved.
        let customCn = Data(#"{"homeCountry":"CN","directDns":"119.29.29.29"}"#.utf8)
        var s3 = try JSONDecoder().decode(Settings.self, from: customCn)
        XCTAssertEqual(s3.directDns, "119.29.29.29")
        XCTAssertTrue(s3.directDnsCustomized)
        s3.setHomeCountry("US")
        XCTAssertEqual(s3.directDns, "119.29.29.29")

        // Explicitly choosing 1.1.1.1 while in CN is preserved when directDnsCustomized is true.
        let explicitCloudflare = Data(#"{"homeCountry":"CN","directDns":"1.1.1.1","directDnsCustomized":true}"#.utf8)
        let s4 = try JSONDecoder().decode(Settings.self, from: explicitCloudflare)
        XCTAssertEqual(s4.effectiveDirectDns, "1.1.1.1")
    }

    func testLegacySettingsMigration() throws {
        let legacyChina = Data(#"{"bypassHome":false,"bypassChina":true,"homeCountry":""}"#.utf8)
        let s1 = try JSONDecoder().decode(Settings.self, from: legacyChina)
        XCTAssertEqual(s1.homeCountry, "CN")

        let legacyDisabled = Data(#"{"bypassHome":false,"bypassChina":false,"homeCountry":"US"}"#.utf8)
        let s2 = try JSONDecoder().decode(Settings.self, from: legacyDisabled)
        XCTAssertEqual(s2.homeCountry, "")

        let legacyAuto = Data(#"{"bypassHome":true,"bypassChina":false,"homeCountry":""}"#.utf8)
        let s3 = try JSONDecoder().decode(Settings.self, from: legacyAuto)
        XCTAssertEqual(s3.homeCountry, "")
    }

    func testGlobalModeHasNoCountryRules() throws {
        let c = try build { $0.mode = .global }
        XCTAssertEqual(route(c)["final"] as? String, "proxy")
        XCTAssertFalse(rules(c).contains { $0["domain_suffix"] != nil })
    }

    func testDirectModeSendsEverythingDirect() throws {
        let c = try build { $0.mode = .direct }
        XCTAssertEqual(route(c)["final"] as? String, "direct")
        XCTAssertEqual((c["dns"] as? [String: Any])?["final"] as? String, "dns-direct")
        XCTAssertFalse(rules(c).contains { $0["action"] as? String == "sniff" }, "Direct mode should not sniff connections")
    }

    func testNoServerFallsBackToDirect() throws {
        let c = try build { $0.nodes = []; $0.selectedId = nil }
        XCTAssertEqual(route(c)["final"] as? String, "direct")
        let servers = ((c["dns"] as? [String: Any])?["servers"] as? [[String: Any]] ?? []).compactMap { $0["tag"] as? String }
        XCTAssertEqual(servers, ["dns-direct"], "no proxy, so no remote DNS through it")
    }

    func testCustomRulesKeepOrderAndActions() throws {
        let c = try build {
            $0.rules = [Rule(type: .domainSuffix, value: "bank.example", action: .direct),
                        Rule(type: .domainKeyword, value: "ads", action: .reject),
                        Rule(type: .ipCidr, value: "8.8.8.0/24", action: .proxy)]
        }
        let r = rules(c)
        let i1 = try XCTUnwrap(r.firstIndex { ($0["domain_suffix"] as? [String]) == ["bank.example"] })
        let i2 = try XCTUnwrap(r.firstIndex { ($0["domain_keyword"] as? [String]) == ["ads"] })
        let i3 = try XCTUnwrap(r.firstIndex { ($0["ip_cidr"] as? [String]) == ["8.8.8.0/24"] })
        XCTAssertTrue(i1 < i2 && i2 < i3)
        XCTAssertEqual(r[i1]["outbound"] as? String, "direct")
        XCTAssertEqual(r[i2]["action"] as? String, "reject")
        XCTAssertEqual(r[i3]["outbound"] as? String, "proxy")
        // Domains sent direct also resolve via the direct DNS.
        let dnsRules = (c["dns"] as? [String: Any])?["rules"] as? [[String: Any]] ?? []
        XCTAssertTrue(dnsRules.contains { ($0["domain_suffix"] as? [String]) == ["bank.example"] && $0["server"] as? String == "dns-direct" })
    }

    func testTunAndClockSettings() throws {
        let c = try build()
        let inbounds = try XCTUnwrap(c["inbounds"] as? [[String: Any]])
        let tun = try XCTUnwrap(inbounds.first)
        XCTAssertEqual(tun["stack"] as? String, "gvisor")
        XCTAssertEqual(tun["mtu"] as? Int, 4064, "Apple Network Extension utun optimal MTU is 4064")
        let excluded = tun["route_exclude_address"] as? [String] ?? []
        XCTAssertTrue(excluded.contains("192.168.0.0/16") && excluded.contains("10.0.0.0/8") && excluded.contains("fe80::/10"))
        XCTAssertFalse(excluded.contains("172.16.0.0/12"), "must not overlap TUN 172.19.0.1/30")
        XCTAssertFalse(excluded.contains("fc00::/7"), "must not overlap FakeIP fc00::/18 or TUN IPv6")
        #if os(macOS)
        XCTAssertTrue(inbounds.contains { ($0["type"] as? String) == "mixed" && ($0["listen_port"] as? Int) == 7890 })
        let httpProxy = (tun["platform"] as? [String: Any])?["http_proxy"] as? [String: Any]
        XCTAssertEqual(httpProxy?["enabled"] as? Bool, true)
        XCTAssertEqual(httpProxy?["server_port"] as? Int, 7890)
        #endif
        XCTAssertEqual(tun["address"] as? [String], ["172.19.0.1/30", "fdfe:dcba:9876::1/126"])
        let r = rules(c)
        let v6Idx = try XCTUnwrap(r.firstIndex { ($0["ip_version"] as? Int) == 6 && ($0["action"] as? String) == "reject" })
        let privIdx = try XCTUnwrap(r.firstIndex { ($0["ip_is_private"] as? Bool) == true && ($0["outbound"] as? String) == "direct" })
        let sniffIdx = try XCTUnwrap(r.firstIndex { ($0["action"] as? String) == "sniff" })
        XCTAssertTrue(v6Idx < sniffIdx && privIdx < sniffIdx, "IPv6 reject and private direct must precede sniff for fast pre-match")
        XCTAssertEqual(r[sniffIdx]["sniffer"] as? [String], ["http", "tls", "quic"])
        XCTAssertEqual(r[sniffIdx]["timeout"] as? String, "100ms")
        XCTAssertTrue(r.contains { ($0["protocol"] as? String) == "quic" && ($0["action"] as? String) == "reject" })
        let dns = c["dns"] as? [String: Any] ?? [:]
        XCTAssertEqual(dns["strategy"] as? String, "ipv4_only")
        XCTAssertEqual(dns["reverse_mapping"] as? Bool, true)
        let dnsServers = (dns["servers"] as? [[String: Any]] ?? []).compactMap { $0["tag"] as? String }
        XCTAssertTrue(dnsServers.contains("dns-fakeip"))
        XCTAssertEqual((c["ntp"] as? [String: Any])?["enabled"] as? Bool, true, "Reality needs an accurate clock")
    }

    func testIPv6AddsAddressAndPrefersV4() throws {
        let c = try build { $0.settings.ipv6 = true }
        let tun = try XCTUnwrap((c["inbounds"] as? [[String: Any]])?.first)
        XCTAssertEqual((tun["address"] as? [String])?.count, 2)
        XCTAssertFalse(rules(c).contains { ($0["ip_version"] as? Int) == 6 && ($0["action"] as? String) == "reject" })
        XCTAssertEqual((c["dns"] as? [String: Any])?["strategy"] as? String, "prefer_ipv4")
    }

    func testBareIpCidrRuleGetsPrefix() throws {
        let c = try build { $0.rules = [Rule(type: .ipCidr, value: "127.0.0.1", action: .direct)] }
        XCTAssertTrue(rules(c).contains { ($0["ip_cidr"] as? [String]) == ["127.0.0.1/32"] })
    }

    #if os(macOS)
    func testDisablingLocalProxyOmitsMixedInboundAndSystemProxy() throws {
        let c = try build { $0.settings.localProxyPort = 0 }
        let inbounds = try XCTUnwrap(c["inbounds"] as? [[String: Any]])
        XCTAssertFalse(inbounds.contains { ($0["type"] as? String) == "mixed" })
        XCTAssertNil(inbounds.first?["platform"])
    }
    #endif
}
