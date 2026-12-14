import Foundation

/// Builds a complete sing-box config from the app's simple settings. Port of the Android ConfigBuilder
/// (without ad blocking, as on Google Play, and without per-app proxy, which iOS doesn't allow).
enum ConfigBuilder {
    typealias JSON = [String: Any]
    private static let bundled = ["geosite-cn", "geoip-cn"]
    // Supplementary WeChat domains not yet present in the bundled geosite-cn.srs.
    private static let extraChinaDomains = ["wechatos.net", "wechatpay.com"]
    // Private/link-local LAN subnets excluded from TUN (avoiding 172.19.0.1/30, 198.18.0.0/15, fc00::/18, fdfe:dcba:9876::1/126).
    private static let lanExcludeCidrs = [
        "10.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/15", "172.18.0.0/16", "172.20.0.0/14", "172.24.0.0/13",
        "192.168.0.0/16", "fe80::/10",
    ]

    /// Copies the bundled rule sets into the App Group so the tunnel extension can read them.
    static func prepareRules() {
        let fm = FileManager.default
        try? fm.createDirectory(at: AppGroup.rulesDir, withIntermediateDirectories: true)
        for name in bundled {
            let dest = AppGroup.rulesDir.appendingPathComponent("\(name).srs")
            if !fm.fileExists(atPath: dest.path), let src = Bundle.main.url(forResource: name, withExtension: "srs") {
                try? fm.copyItem(at: src, to: dest)
            }
        }
    }

    static func build(_ state: AppState) -> String {
        prepareRules()
        let node = state.selected
        let s = state.settings
        let mode: Mode = node == nil ? .direct : state.mode
        let usingRules = mode == .rule
        let home = Country.normalized(s.homeCountry)
        // For mainland China, use the bundled China geosite and geoip lists.
        let bypassChina = home == "CN"
        let homeGeoip: URL? = {
            guard !home.isEmpty, !bypassChina else { return nil }
            let f = Country.geoipFile(home)
            return FileManager.default.fileExists(atPath: f.path) ? f : nil
        }()

        // outbounds
        var outbounds: [JSON] = []
        if let node, var o = (try? JSONSerialization.jsonObject(with: Data(node.outbound.utf8))) as? JSON {
            o["tag"] = "proxy"
            outbounds.append(o)
        }
        outbounds.append(["type": "direct", "tag": "direct"])
        let hasProxy = outbounds.count > 1

        // rule sets
        var ruleSets: [JSON] = []
        func local(_ tag: String, _ url: URL) {
            ruleSets.append(["type": "local", "tag": tag, "format": "binary", "path": url.path])
        }
        let customGeoip = Array(Set(state.rules.filter { $0.type == .geoip && $0.value.uppercased() != "LAN" }.map { $0.value.lowercased() }))
        if usingRules {
            if bypassChina || customGeoip.contains("cn") {
                local("geosite-cn", AppGroup.rulesDir.appendingPathComponent("geosite-cn.srs"))
                local("geoip-cn", AppGroup.rulesDir.appendingPathComponent("geoip-cn.srs"))
            }
            if let homeGeoip { local("geoip-home", homeGeoip) }
            for code in customGeoip where code != "cn" {
                ruleSets.append(["type": "remote", "tag": "geoip-\(code)", "format": "binary",
                                 "url": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-\(code).srs",
                                 "download_detour": hasProxy ? "proxy" : "direct"])
            }
        }

        // route: DNS hijack, IPv6 reject, and private-LAN direct run before sniff so pre-match
        // rejects IPv6 on SYN (instant IPv4 fallback for dual-stack apps like WeChat) and avoids sniffing LAN/DNS.
        var rules: [JSON] = [
            ["protocol": "dns", "action": "hijack-dns"],
            ["port": 53, "action": "hijack-dns"],
        ]
        if !s.ipv6 {
            // Claim IPv6 on TUN and reject it cleanly so IPv6 never leaks out the physical interface.
            rules.append(["ip_version": 6, "action": "reject"])
        }
        rules.append(["ip_is_private": true, "outbound": "direct"])
        if mode != .direct {
            rules.append(["action": "sniff", "sniffer": ["http", "tls", "quic"], "timeout": "100ms"])
        }
        var dnsRules: [JSON] = []
        if usingRules {
            for r in state.rules {
                var rule: JSON
                switch r.type {
                case .domainSuffix: rule = ["domain_suffix": [r.value]]
                case .domain: rule = ["domain": [r.value]]
                case .domainKeyword: rule = ["domain_keyword": [r.value]]
                case .ipCidr:
                    let cidr = normalizeCidr(r.value)
                    rule = ["ip_cidr": [cidr]]
                case .geoip: rule = r.value.uppercased() == "LAN" ? ["ip_is_private": true] : ["rule_set": "geoip-\(r.value.lowercased())"]
                }
                switch r.action {
                case .proxy: rule["outbound"] = hasProxy ? "proxy" : "direct"
                case .direct: rule["outbound"] = "direct"
                case .reject: rule["action"] = "reject"
                }
                rules.append(rule)
                // Domains sent direct also resolve with the direct DNS so CDNs pick a nearby server.
                if r.action == .direct, r.type != .ipCidr, r.type != .geoip {
                    var d = rule; d.removeValue(forKey: "outbound"); d["server"] = "dns-direct"
                    dnsRules.append(d)
                }
            }
            if !home.isEmpty, !bypassChina {
                let tld = ["." + Country.ccTld(home)]
                rules.append(["domain_suffix": tld, "outbound": "direct"])
                if homeGeoip != nil { rules.append(["rule_set": "geoip-home", "outbound": "direct"]) }
                dnsRules.append(["domain_suffix": tld, "server": "dns-direct"])
            }
            if bypassChina {
                rules.append(["rule_set": ["geosite-cn", "geoip-cn"], "outbound": "direct"])
                rules.append(["domain_suffix": extraChinaDomains, "outbound": "direct"])
                dnsRules.append(["rule_set": "geosite-cn", "server": "dns-direct"])
                dnsRules.append(["domain_suffix": extraChinaDomains, "server": "dns-direct"])
            }
        }
        let useFakeIP = mode != .direct && hasProxy
        if useFakeIP {
            // Fall back from QUIC (UDP 443) to TCP/TLS on proxied traffic so Google/CLI/browsers stay stable.
            rules.append(["protocol": "quic", "action": "reject"])
        }
        let route: JSON = ["rules": rules, "rule_set": ruleSets, "final": mode == .direct ? "direct" : "proxy",
                           "auto_detect_interface": true, "default_domain_resolver": "dns-direct"]

        // dns
        var dnsServers: [JSON] = [["type": "udp", "tag": "dns-direct", "server": s.effectiveDirectDns]]
        if hasProxy { dnsServers.append(["type": "https", "tag": "dns-remote", "server": s.remoteDns, "detour": "proxy"]) }
        if useFakeIP {
            var fakeip: JSON = ["type": "fakeip", "tag": "dns-fakeip", "inet4_range": "198.18.0.0/15"]
            if s.ipv6 { fakeip["inet6_range"] = "fc00::/18" }
            dnsServers.append(fakeip)
            // Suppress HTTPS/SVCB ipv4hint & h3 hints so Apple clients use FakeIP + TCP cleanly.
            dnsRules.append(["query_type": ["HTTPS"], "action": "predefined", "rcode": "NOERROR"])
            dnsRules.append(["query_type": ["A", "AAAA"], "server": "dns-fakeip", "rewrite_ttl": 1])
        }
        let dns: JSON = ["servers": dnsServers, "rules": dnsRules,
                         "final": (mode == .direct || !hasProxy) ? "dns-direct" : "dns-remote",
                         "strategy": s.ipv6 ? "prefer_ipv4" : "ipv4_only",
                         // Restore domain names for direct-resolved IPs (e.g. WeChat MMTLS without TLS SNI).
                         "reverse_mapping": true]

        // tun: always include an IPv6 address so the tunnel claims ::/0 (rejected above when IPv6 is off).
        // Apple Network Extension utun peaks at 4064 bytes (4096 - UTUN_IF_HEADROOM_SIZE); >4064 triggers
        // chained mbuf slowdowns on iOS and 1500 needlessly multiplies per-packet overhead on macOS.
        let address = ["172.19.0.1/30", "fdfe:dcba:9876::1/126"]
        let mtu = 4064
        var tun: JSON = ["type": "tun", "tag": "tun-in", "address": address, "mtu": mtu,
                         "route_exclude_address": lanExcludeCidrs,
                         "auto_route": true, "strict_route": true, "stack": "gvisor"]
        var inbounds: [JSON] = []
        #if os(macOS)
        if let port = s.effectiveLocalProxyPort {
            if s.systemProxy {
                tun["platform"] = [
                    "http_proxy": [
                        "enabled": true,
                        "server": "127.0.0.1",
                        "server_port": port,
                        "bypass_domain": ["127.0.0.1", "localhost", "::1", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "*.local"],
                    ]
                ]
            }
            inbounds.append(tun)
            inbounds.append(["type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": port])
        } else {
            inbounds.append(tun)
        }
        #else
        inbounds.append(tun)
        #endif

        let config: JSON = [
            "log": ["level": "info"],
            // Reality rejects clients whose clock is off; don't trust the device clock.
            "ntp": ["enabled": true, "server": "ntp.aliyun.com", "server_port": 123, "interval": "30m", "domain_resolver": "dns-direct"],
            "dns": dns,
            "inbounds": inbounds,
            "outbounds": outbounds,
            "route": route,
            "experimental": ["cache_file": ["enabled": true, "store_fakeip": useFakeIP]],
        ]
        let data = (try? JSONSerialization.data(withJSONObject: config, options: [.prettyPrinted, .sortedKeys])) ?? Data()
        return String(data: data, encoding: .utf8) ?? "{}"
    }

    private static func normalizeCidr(_ raw: String) -> String {
        let v = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if v.contains("/") { return v }
        return v.contains(":") ? "\(v)/128" : "\(v)/32"
    }

    /// Writes the config where the tunnel extension reads it.
    static func write(_ state: AppState) {
        try? build(state).write(to: AppGroup.configURL, atomically: true, encoding: .utf8)
    }
}
