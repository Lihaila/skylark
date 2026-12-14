package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Supplementary WeChat domains not yet present in the bundled geosite-cn.srs.
var extraChinaDomains = []string{"wechatos.net", "wechatpay.com"}

// Private/link-local LAN subnets excluded from TUN (avoiding 172.19.0.1/30, 198.18.0.0/15, fc00::/18, fdfe:dcba:9876::1/126).
var lanExcludeCIDRs = []string{
	"10.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/15", "172.18.0.0/16", "172.20.0.0/14", "172.24.0.0/13",
	"192.168.0.0/16", "fe80::/10",
}

// BuildConfig turns the app's simple settings into a complete sing-box config. Port of the iOS
// ConfigBuilder (no ad blocking, no per-app proxy). rulesDir holds the .srs rule sets.
// clashAddr/clashSecret are the local API used for traffic stats ("" = none).
func BuildConfig(state AppState, home, rulesDir, clashAddr, clashSecret string) string {
	node := state.Selected()
	s := state.Settings
	mode := state.Mode
	if node == nil {
		mode = ModeDirect
	}
	usingRules := mode == ModeRule
	home = NormalizeCountry(home)
	// For mainland China, use the bundled China geosite and geoip lists.
	bypassChina := home == "CN"
	homeGeoip := ""
	if home != "" && !bypassChina {
		if f := GeoipFile(rulesDir, home); fileExists(f) {
			homeGeoip = f
		}
	}

	// outbounds
	var outbounds []obj
	if node != nil {
		var o obj
		if json.Unmarshal([]byte(node.Outbound), &o) == nil {
			o["tag"] = "proxy"
			outbounds = append(outbounds, o)
		}
	}
	outbounds = append(outbounds, obj{"type": "direct", "tag": "direct"})
	hasProxy := len(outbounds) > 1
	proxyOr := func() string {
		if hasProxy {
			return "proxy"
		}
		return "direct"
	}

	// rule sets
	ruleSets := []obj{}
	local := func(tag, path string) {
		ruleSets = append(ruleSets, obj{"type": "local", "tag": tag, "format": "binary", "path": path})
	}
	geoSet := map[string]bool{}
	for _, r := range state.Rules {
		if r.Type == GeoIP && !strings.EqualFold(r.Value, "LAN") {
			geoSet[strings.ToLower(r.Value)] = true
		}
	}
	customGeoip := make([]string, 0, len(geoSet))
	for c := range geoSet {
		customGeoip = append(customGeoip, c)
	}
	sort.Strings(customGeoip)
	if usingRules {
		if bypassChina || geoSet["cn"] {
			local("geosite-cn", filepath.Join(rulesDir, "geosite-cn.srs"))
			local("geoip-cn", filepath.Join(rulesDir, "geoip-cn.srs"))
		}
		if homeGeoip != "" {
			local("geoip-home", homeGeoip)
		}
		for _, code := range customGeoip {
			if code == "cn" {
				continue
			}
			ruleSets = append(ruleSets, obj{"type": "remote", "tag": "geoip-" + code, "format": "binary",
				"url":             "https://cdn.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-" + code + ".srs",
				"download_detour": proxyOr()})
		}
	}

	// route: DNS hijack, IPv6 reject, and private-LAN direct run before sniff so pre-match
	// rejects IPv6 on SYN (instant IPv4 fallback for dual-stack apps like WeChat) and avoids sniffing LAN/DNS.
	rules := []obj{
		{"protocol": "dns", "action": "hijack-dns"},
		{"port": 53, "action": "hijack-dns"},
	}
	if !s.IPv6 {
		// Claim IPv6 on TUN and reject it cleanly so IPv6 never leaks out the physical interface.
		rules = append(rules, obj{"ip_version": 6, "action": "reject"})
	}
	rules = append(rules, obj{"ip_is_private": true, "outbound": "direct"})
	if mode != ModeDirect {
		rules = append(rules, obj{"action": "sniff", "sniffer": []string{"http", "tls", "quic"}, "timeout": "100ms"})
	}
	dnsRules := []obj{}
	if usingRules {
		for _, r := range state.Rules {
			var rule obj
			switch r.Type {
			case DomainSuffix:
				rule = obj{"domain_suffix": []string{r.Value}}
			case Domain:
				rule = obj{"domain": []string{r.Value}}
			case DomainKeyword:
				rule = obj{"domain_keyword": []string{r.Value}}
			case IPCIDR:
				rule = obj{"ip_cidr": []string{normalizeCIDR(r.Value)}}
			case GeoIP:
				if strings.EqualFold(r.Value, "LAN") {
					rule = obj{"ip_is_private": true}
				} else {
					rule = obj{"rule_set": "geoip-" + strings.ToLower(r.Value)}
				}
			default:
				continue
			}
			switch r.Action {
			case ActionProxy:
				rule["outbound"] = proxyOr()
			case ActionDirect:
				rule["outbound"] = "direct"
			case ActionReject:
				rule["action"] = "reject"
			}
			rules = append(rules, rule)
			// Domains sent direct also resolve with the direct DNS so CDNs pick a nearby server.
			if r.Action == ActionDirect && r.Type != IPCIDR && r.Type != GeoIP {
				d := obj{}
				for k, v := range rule {
					if k != "outbound" {
						d[k] = v
					}
				}
				d["server"] = "dns-direct"
				dnsRules = append(dnsRules, d)
			}
		}
		if home != "" && !bypassChina {
			tld := []string{"." + CCTLD(home)}
			rules = append(rules, obj{"domain_suffix": tld, "outbound": "direct"})
			if homeGeoip != "" {
				rules = append(rules, obj{"rule_set": "geoip-home", "outbound": "direct"})
			}
			dnsRules = append(dnsRules, obj{"domain_suffix": tld, "server": "dns-direct"})
		}
		if bypassChina {
			rules = append(rules, obj{"rule_set": []string{"geosite-cn", "geoip-cn"}, "outbound": "direct"})
			rules = append(rules, obj{"domain_suffix": extraChinaDomains, "outbound": "direct"})
			dnsRules = append(dnsRules, obj{"rule_set": "geosite-cn", "server": "dns-direct"})
			dnsRules = append(dnsRules, obj{"domain_suffix": extraChinaDomains, "server": "dns-direct"})
		}
	}
	useFakeIP := mode != ModeDirect && hasProxy
	if useFakeIP {
		// Fall back from QUIC (UDP 443) to TCP/TLS on proxied traffic so Google/CLI/browsers stay stable.
		rules = append(rules, obj{"protocol": "quic", "action": "reject"})
	}
	final := "proxy"
	if mode == ModeDirect {
		final = "direct"
	}
	route := obj{"rules": rules, "rule_set": ruleSets, "final": final,
		"auto_detect_interface": true, "default_domain_resolver": "dns-direct"}

	// dns
	directDNS := strings.TrimSpace(s.DirectDNS)
	if directDNS == "" || (bypassChina && !s.DirectDNSCustomized && directDNS == DefaultDirectDNSGlobal) {
		directDNS = DefaultDirectDNS(home)
	}
	dnsServers := []obj{{"type": "udp", "tag": "dns-direct", "server": directDNS}}
	if hasProxy {
		dnsServers = append(dnsServers, obj{"type": "https", "tag": "dns-remote", "server": s.RemoteDNS, "detour": "proxy"})
	}
	if useFakeIP {
		fakeip := obj{"type": "fakeip", "tag": "dns-fakeip", "inet4_range": "198.18.0.0/15"}
		if s.IPv6 {
			fakeip["inet6_range"] = "fc00::/18"
		}
		dnsServers = append(dnsServers, fakeip)
		dnsRules = append(dnsRules, obj{"query_type": []string{"HTTPS"}, "action": "predefined", "rcode": "NOERROR"})
		dnsRules = append(dnsRules, obj{"query_type": []string{"A", "AAAA"}, "server": "dns-fakeip", "rewrite_ttl": 1})
	}
	dnsFinal := "dns-remote"
	if mode == ModeDirect || !hasProxy {
		dnsFinal = "dns-direct"
	}
	strategy := "ipv4_only"
	if s.IPv6 {
		strategy = "prefer_ipv4"
	}
	// reverse_mapping restores domain names for direct-resolved IPs (e.g. WeChat MMTLS without TLS SNI).
	dns := obj{"servers": dnsServers, "rules": dnsRules, "final": dnsFinal, "strategy": strategy, "reverse_mapping": true}

	// tun: always include an IPv6 address so the tunnel claims ::/0 (rejected above when IPv6 is off).
	// mixed stack uses the OS native kernel TCP stack + gVisor UDP for high-throughput desktop transfers.
	address := []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"}
	tun := obj{"type": "tun", "tag": "tun-in", "interface_name": "Skylark", "address": address, "mtu": 65535,
		"route_exclude_address": lanExcludeCIDRs,
		"auto_route": true, "strict_route": true, "stack": "mixed"}

	experimental := obj{"cache_file": obj{"enabled": true, "store_fakeip": useFakeIP}}
	if clashAddr != "" {
		experimental["clash_api"] = obj{"external_controller": clashAddr, "secret": clashSecret}
	}
	config := obj{
		"log": obj{"level": "info"},
		// Reality rejects clients whose clock is off; don't trust the PC clock.
		"ntp":          obj{"enabled": true, "server": "ntp.aliyun.com", "server_port": 123, "interval": "30m", "domain_resolver": "dns-direct"},
		"dns":          dns,
		"inbounds":     []obj{tun},
		"outbounds":    outbounds,
		"route":        route,
		"experimental": experimental,
	}
	data, _ := json.MarshalIndent(config, "", "  ")
	return string(data)
}

func normalizeCIDR(raw string) string {
	v := strings.TrimSpace(raw)
	if strings.Contains(v, "/") {
		return v
	}
	if strings.Contains(v, ":") {
		return v + "/128"
	}
	return v + "/32"
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }
