package core

import (
	"encoding/json"
	"reflect"
	"testing"
)

// Routing decisions in the generated sing-box config (same cases as iOS).

var testNode = Node{ID: "n1", Name: "LA", Outbound: `{"type":"trojan","server":"t.example","server_port":443,"password":"x","tls":{"enabled":true}}`}

func build(t *testing.T, change func(*AppState)) map[string]any {
	t.Helper()
	s := DefaultState()
	s.Nodes = []Node{testNode}
	s.SelectedID = testNode.ID
	s.Settings.HomeCountry = "JP"
	if change != nil {
		change(&s)
	}
	var c map[string]any
	if err := json.Unmarshal([]byte(BuildConfig(s, EffectiveCountry(s.Settings), t.TempDir(), "", "")), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func route(c map[string]any) map[string]any { return m(c["route"]) }
func rules(c map[string]any) []map[string]any {
	out := []map[string]any{}
	for _, r := range route(c)["rules"].([]any) {
		out = append(out, m(r))
	}
	return out
}
func strs(v any) []string {
	a, _ := v.([]any)
	out := []string{}
	for _, x := range a {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}
func hasRule(c map[string]any, f func(map[string]any) bool) int {
	for i, r := range rules(c) {
		if f(r) {
			return i
		}
	}
	return -1
}

func TestSmartModeSendsHomeCountryDirect(t *testing.T) {
	c := build(t, nil)
	eq(t, route(c)["final"], "proxy")
	if hasRule(c, func(r map[string]any) bool {
		return reflect.DeepEqual(strs(r["domain_suffix"]), []string{".jp"}) && r["outbound"] == "direct"
	}) < 0 {
		t.Error("missing .jp direct rule")
	}
	first := m(c["outbounds"].([]any)[0])
	eq(t, first["tag"], "proxy")
	eq(t, first["type"], "trojan")
}

func TestUnitedKingdomUsesUkDomain(t *testing.T) {
	c := build(t, func(s *AppState) { s.Settings.HomeCountry = "GB" })
	if hasRule(c, func(r map[string]any) bool { return reflect.DeepEqual(strs(r["domain_suffix"]), []string{".uk"}) }) < 0 {
		t.Error("missing .uk rule")
	}
}

func TestDefaultHasNoCountryBypass(t *testing.T) {
	c := build(t, func(s *AppState) { s.Settings.HomeCountry = "" })
	eq(t, route(c)["final"], "proxy")
	if hasRule(c, func(r map[string]any) bool { return r["domain_suffix"] != nil || r["rule_set"] != nil }) >= 0 {
		t.Error("empty direct country must not add country rules")
	}
}

func TestChinaDirectCountryAddsBundledRuleSets(t *testing.T) {
	c := build(t, func(s *AppState) { s.Settings.HomeCountry = "CN" })
	tags := map[string]bool{}
	for _, x := range route(c)["rule_set"].([]any) {
		tags[m(x)["tag"].(string)] = true
	}
	if !tags["geosite-cn"] || !tags["geoip-cn"] {
		t.Error("missing China rule sets")
	}
	if hasRule(c, func(r map[string]any) bool { return reflect.DeepEqual(strs(r["domain_suffix"]), []string{".cn"}) }) >= 0 {
		t.Error("CN should use bundled geosite/geoip instead of .cn suffix")
	}
	if hasRule(c, func(r map[string]any) bool {
		return reflect.DeepEqual(strs(r["domain_suffix"]), []string{"wechatos.net", "wechatpay.com"}) && r["outbound"] == "direct"
	}) < 0 {
		t.Error("missing supplementary WeChat direct domains")
	}
	var directServer string
	for _, x := range m(c["dns"])["servers"].([]any) {
		if m(x)["tag"] == "dns-direct" {
			directServer, _ = m(x)["server"].(string)
		}
	}
	eq(t, directServer, "223.5.5.5")
}

func TestChinaDirectDNSMigrationAndCustomization(t *testing.T) {
	var s1 Settings
	if err := json.Unmarshal([]byte(`{"homeCountry":"CN","directDns":"1.1.1.1"}`), &s1); err != nil {
		t.Fatal(err)
	}
	eq(t, s1.DirectDNS, "223.5.5.5")
	eq(t, s1.DirectDNSCustomized, false)

	s1.SetHomeCountry("US")
	eq(t, s1.DirectDNS, "1.1.1.1")
	s1.SetHomeCountry("CN")
	eq(t, s1.DirectDNS, "223.5.5.5")

	var s2 Settings
	if err := json.Unmarshal([]byte(`{"homeCountry":"CN","directDns":"119.29.29.29"}`), &s2); err != nil {
		t.Fatal(err)
	}
	eq(t, s2.DirectDNS, "119.29.29.29")
	eq(t, s2.DirectDNSCustomized, true)
	s2.SetHomeCountry("US")
	eq(t, s2.DirectDNS, "119.29.29.29")

	var s3 Settings
	if err := json.Unmarshal([]byte(`{"homeCountry":"CN","directDns":"1.1.1.1","directDnsCustomized":true}`), &s3); err != nil {
		t.Fatal(err)
	}
	eq(t, s3.EffectiveDirectDNS(), "1.1.1.1")
}

func TestLegacySettingsMigration(t *testing.T) {
	var s1, s2, s3 Settings
	if err := json.Unmarshal([]byte(`{"bypassHome":false,"bypassChina":true,"homeCountry":""}`), &s1); err != nil {
		t.Fatal(err)
	}
	eq(t, s1.HomeCountry, "CN")
	if err := json.Unmarshal([]byte(`{"bypassHome":false,"bypassChina":false,"homeCountry":"US"}`), &s2); err != nil {
		t.Fatal(err)
	}
	eq(t, s2.HomeCountry, "")
	if err := json.Unmarshal([]byte(`{"bypassHome":true,"bypassChina":false,"homeCountry":""}`), &s3); err != nil {
		t.Fatal(err)
	}
	eq(t, s3.HomeCountry, "")
}

func TestGlobalModeHasNoCountryRules(t *testing.T) {
	c := build(t, func(s *AppState) { s.Mode = ModeGlobal })
	eq(t, route(c)["final"], "proxy")
	if hasRule(c, func(r map[string]any) bool { return r["domain_suffix"] != nil }) >= 0 {
		t.Error("global mode must not have country rules")
	}
}

func TestDirectModeSendsEverythingDirect(t *testing.T) {
	c := build(t, func(s *AppState) { s.Mode = ModeDirect })
	eq(t, route(c)["final"], "direct")
	eq(t, m(c["dns"])["final"], "dns-direct")
	if hasRule(c, func(r map[string]any) bool { return r["action"] == "sniff" }) >= 0 {
		t.Error("direct mode should not sniff connections")
	}
}

func TestNoServerFallsBackToDirect(t *testing.T) {
	c := build(t, func(s *AppState) { s.Nodes = nil; s.SelectedID = "" })
	eq(t, route(c)["final"], "direct")
	var tags []string
	for _, x := range m(c["dns"])["servers"].([]any) {
		tags = append(tags, m(x)["tag"].(string))
	}
	eq(t, tags, []string{"dns-direct"})
}

func TestCustomRulesKeepOrderAndActions(t *testing.T) {
	c := build(t, func(s *AppState) {
		s.Rules = []Rule{{ID: "1", Type: DomainSuffix, Value: "bank.example", Action: ActionDirect},
			{ID: "2", Type: DomainKeyword, Value: "ads", Action: ActionReject},
			{ID: "3", Type: IPCIDR, Value: "8.8.8.0/24", Action: ActionProxy}}
	})
	i1 := hasRule(c, func(r map[string]any) bool { return reflect.DeepEqual(strs(r["domain_suffix"]), []string{"bank.example"}) })
	i2 := hasRule(c, func(r map[string]any) bool { return reflect.DeepEqual(strs(r["domain_keyword"]), []string{"ads"}) })
	i3 := hasRule(c, func(r map[string]any) bool { return reflect.DeepEqual(strs(r["ip_cidr"]), []string{"8.8.8.0/24"}) })
	if !(i1 >= 0 && i1 < i2 && i2 < i3) {
		t.Fatalf("order wrong: %d %d %d", i1, i2, i3)
	}
	r := rules(c)
	eq(t, r[i1]["outbound"], "direct")
	eq(t, r[i2]["action"], "reject")
	eq(t, r[i3]["outbound"], "proxy")
	found := false
	for _, x := range m(c["dns"])["rules"].([]any) {
		d := m(x)
		if reflect.DeepEqual(strs(d["domain_suffix"]), []string{"bank.example"}) && d["server"] == "dns-direct" {
			found = true
		}
	}
	if !found {
		t.Error("direct domains must resolve via the direct DNS")
	}
}

func TestTunAndClockSettings(t *testing.T) {
	c := build(t, nil)
	tun := m(c["inbounds"].([]any)[0])
	eq(t, tun["stack"], "mixed")
	eq(t, tun["mtu"], 65535)
	eq(t, strs(tun["address"]), []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"})
	excluded := strs(tun["route_exclude_address"])
	hasEx := func(cidr string) bool {
		for _, x := range excluded {
			if x == cidr {
				return true
			}
		}
		return false
	}
	if !hasEx("192.168.0.0/16") || !hasEx("10.0.0.0/8") || !hasEx("fe80::/10") {
		t.Errorf("missing expected LAN exclusions: %v", excluded)
	}
	if hasEx("172.16.0.0/12") || hasEx("fc00::/7") {
		t.Errorf("LAN exclusions must not overlap TUN or FakeIP ranges: %v", excluded)
	}
	v6Idx := hasRule(c, func(r map[string]any) bool { return r["ip_version"] == float64(6) && r["action"] == "reject" })
	privIdx := hasRule(c, func(r map[string]any) bool { return r["ip_is_private"] == true && r["outbound"] == "direct" })
	sniffIdx := hasRule(c, func(r map[string]any) bool { return r["action"] == "sniff" })
	if v6Idx < 0 || privIdx < 0 || sniffIdx < 0 || !(v6Idx < sniffIdx && privIdx < sniffIdx) {
		t.Errorf("expected IPv6 reject (%d) and private direct (%d) before sniff (%d)", v6Idx, privIdx, sniffIdx)
	}
	if sniffIdx >= 0 {
		r := rules(c)[sniffIdx]
		if !reflect.DeepEqual(strs(r["sniffer"]), []string{"http", "tls", "quic"}) {
			t.Errorf("unexpected sniffers: %v", r["sniffer"])
		}
		eq(t, r["timeout"], "100ms")
	}
	if hasRule(c, func(r map[string]any) bool { return r["protocol"] == "quic" && r["action"] == "reject" }) < 0 {
		t.Error("expected QUIC reject rule when proxying")
	}
	eq(t, m(c["dns"])["strategy"], "ipv4_only")
	eq(t, m(c["dns"])["reverse_mapping"], true)
	hasFakeIP := false
	for _, x := range m(c["dns"])["servers"].([]any) {
		if m(x)["tag"] == "dns-fakeip" {
			hasFakeIP = true
		}
	}
	if !hasFakeIP {
		t.Error("expected dns-fakeip server")
	}
	eq(t, m(c["ntp"])["enabled"], true)
}

func TestIPv6AddsAddressAndPrefersV4(t *testing.T) {
	c := build(t, func(s *AppState) { s.Settings.IPv6 = true })
	eq(t, len(strs(m(c["inbounds"].([]any)[0])["address"])), 2)
	if hasRule(c, func(r map[string]any) bool { return r["ip_version"] == float64(6) && r["action"] == "reject" }) >= 0 {
		t.Error("IPv6 reject rule must not be present when IPv6 is enabled")
	}
	eq(t, m(c["dns"])["strategy"], "prefer_ipv4")
}

func TestBareIpCidrRuleGetsPrefix(t *testing.T) {
	c := build(t, func(s *AppState) {
		s.Rules = []Rule{{ID: "1", Type: IPCIDR, Value: "127.0.0.1", Action: ActionDirect}}
	})
	if hasRule(c, func(r map[string]any) bool { return reflect.DeepEqual(strs(r["ip_cidr"]), []string{"127.0.0.1/32"}) }) < 0 {
		t.Error("bare IPv4 rule must be normalized to /32")
	}
}
