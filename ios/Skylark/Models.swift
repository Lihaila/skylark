import Foundation

/// A proxy server. `outbound` is a sing-box outbound object (JSON, without "tag").
struct Node: Codable, Identifiable, Equatable {
    var id = UUID().uuidString
    var name: String
    var outbound: String
    var subId: String?

    private var json: [String: Any] {
        (try? JSONSerialization.jsonObject(with: Data(outbound.utf8))) as? [String: Any] ?? [:]
    }
    var type: String { json["type"] as? String ?? "?" }
    var server: String { json["server"] as? String ?? "" }
    var port: Int { json["server_port"] as? Int ?? 0 }
}

struct Subscription: Codable, Identifiable, Equatable {
    var id = UUID().uuidString
    var name: String
    var url: String
    var updatedAt: Date?
}

enum Mode: String, Codable, CaseIterable { case rule = "RULE", global = "GLOBAL", direct = "DIRECT" }

enum RuleType: String, Codable, CaseIterable, Identifiable {
    case domainSuffix = "DOMAIN_SUFFIX", domain = "DOMAIN", domainKeyword = "DOMAIN_KEYWORD", ipCidr = "IP_CIDR", geoip = "GEOIP"
    var id: String { rawValue }
    var label: String {
        switch self {
        case .domainSuffix: "DOMAIN-SUFFIX"
        case .domain: "DOMAIN"
        case .domainKeyword: "DOMAIN-KEYWORD"
        case .ipCidr: "IP-CIDR"
        case .geoip: "GEOIP"
        }
    }
}

enum RuleAction: String, Codable, CaseIterable { case proxy = "PROXY", direct = "DIRECT", reject = "REJECT" }

struct Rule: Codable, Identifiable, Equatable {
    var id = UUID().uuidString
    var type: RuleType
    var value: String
    var action: RuleAction
}

struct Settings: Codable, Equatable {
    /// ISO country code for Smart mode direct routing; empty means off (no country bypass).
    var homeCountry = ""
    var ipv6 = false
    var remoteDns = "1.1.1.1"
    var directDns = "1.1.1.1"
    /// macOS local HTTP/SOCKS5 mixed proxy port; 0 disables the local proxy.
    var localProxyPort = 7890
    /// macOS system HTTP/HTTPS proxy (managed by NetworkExtension while connected).
    var systemProxy = true

    init(homeCountry: String = "", ipv6: Bool = false, remoteDns: String = "1.1.1.1", directDns: String = "1.1.1.1", localProxyPort: Int = 7890, systemProxy: Bool = true) {
        self.homeCountry = homeCountry
        self.ipv6 = ipv6
        self.remoteDns = remoteDns
        self.directDns = directDns
        self.localProxyPort = localProxyPort
        self.systemProxy = systemProxy
    }

    private enum CodingKeys: String, CodingKey {
        case homeCountry, ipv6, remoteDns, directDns, localProxyPort, systemProxy
        // Legacy keys kept for one-way migration from older state.json files.
        case bypassHome, bypassChina
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let rawHome = Country.normalized(try c.decodeIfPresent(String.self, forKey: .homeCountry) ?? "")
        let legacyBypassHome = try c.decodeIfPresent(Bool.self, forKey: .bypassHome)
        let legacyBypassChina = try c.decodeIfPresent(Bool.self, forKey: .bypassChina) ?? false
        if !rawHome.isEmpty {
            if legacyBypassHome == false {
                homeCountry = legacyBypassChina ? "CN" : ""
            } else {
                homeCountry = rawHome
            }
        } else {
            homeCountry = legacyBypassChina ? "CN" : ""
        }
        ipv6 = try c.decodeIfPresent(Bool.self, forKey: .ipv6) ?? false
        remoteDns = try c.decodeIfPresent(String.self, forKey: .remoteDns) ?? "1.1.1.1"
        directDns = try c.decodeIfPresent(String.self, forKey: .directDns) ?? "1.1.1.1"
        localProxyPort = try c.decodeIfPresent(Int.self, forKey: .localProxyPort) ?? 7890
        systemProxy = try c.decodeIfPresent(Bool.self, forKey: .systemProxy) ?? true
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(homeCountry, forKey: .homeCountry)
        try c.encode(ipv6, forKey: .ipv6)
        try c.encode(remoteDns, forKey: .remoteDns)
        try c.encode(directDns, forKey: .directDns)
        try c.encode(localProxyPort, forKey: .localProxyPort)
        try c.encode(systemProxy, forKey: .systemProxy)
    }

    var effectiveLocalProxyPort: Int? {
        (1...65535).contains(localProxyPort) ? localProxyPort : nil
    }

    var terminalProxyCommand: String? {
        guard let p = effectiveLocalProxyPort else { return nil }
        return "export http_proxy=http://127.0.0.1:\(p) https_proxy=http://127.0.0.1:\(p) all_proxy=socks5://127.0.0.1:\(p)"
    }
}

struct AppState: Codable, Equatable {
    var nodes: [Node] = []
    var subs: [Subscription] = []
    var selectedId: String?
    var mode: Mode = .rule
    var rules: [Rule] = []
    var settings = Settings()

    var selected: Node? { nodes.first { $0.id == selectedId } ?? nodes.first }
}
