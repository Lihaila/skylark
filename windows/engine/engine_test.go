package engine

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Lihaila/skylark/windows/core"
)

// The generated configs must be accepted by the real sing-box, for every mode.
func TestGeneratedConfigsAreValid(t *testing.T) {
	link := "vless://11111111-2222-3333-4444-555555555555@203.0.113.9:443?flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=HUlxnxDxb-gHyeSjMIjIIt3vvK3AeDrw--0Vwmhl1Jo&sid=0123abcd&type=tcp#Reality"
	nodes := core.ParseText(link)
	if len(nodes) != 1 {
		t.Fatal("parse failed")
	}
	dir := t.TempDir()
	for _, name := range []string{"geosite-cn.srs", "geoip-cn.srs"} {
		data, err := os.ReadFile(filepath.Join("..", "rules", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, home := range []string{"JP", "CN"} {
		for _, mode := range []core.Mode{core.ModeRule, core.ModeGlobal, core.ModeDirect} {
			s := core.DefaultState()
			s.Nodes = nodes
			s.Mode = mode
			s.Settings.HomeCountry = home
			s.Rules = []core.Rule{{ID: "1", Type: core.DomainSuffix, Value: "example.com", Action: core.ActionDirect},
				{ID: "2", Type: core.GeoIP, Value: "LAN", Action: core.ActionDirect}}
			cfg := core.BuildConfig(s, home, dir, "127.0.0.1:9090", "secret")
			if err := Check(cfg); err != nil {
				t.Errorf("home %s mode %s: %v\n%s", home, mode, err, cfg)
			}
		}
	}
}

// URLTestAll accepts Hysteria2 and filters malformed nodes without failing the batch.
func TestURLTestAllHandlesHysteria2AndMalformedNodes(t *testing.T) {
	hy2 := core.ParseText("hy2://secret@127.0.0.1:1?sni=example.com&insecure=1#hy2")
	if len(hy2) != 1 {
		t.Fatal("hy2 parse failed")
	}
	hy2[0].ID = "hy2-node"
	bad := core.Node{ID: "bad-node", Name: "bad", Outbound: `{"type":"unknown_protocol"}`}
	broken := core.Node{ID: "broken-json", Name: "broken", Outbound: `{not-json`}

	res, err := URLTestAll([]core.Node{hy2[0], bad, broken}, "1.1.1.1", 300*time.Millisecond)
	if err != nil {
		t.Fatalf("URLTestAll returned error: %v", err)
	}
	for _, id := range []string{"hy2-node", "bad-node", "broken-json"} {
		if got, ok := res[id]; !ok || got != -1 {
			t.Errorf("node %s: got (%d, %v), want (-1, true)", id, got, ok)
		}
	}
}
