package core

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// Node is a proxy server. Outbound is a sing-box outbound object (JSON, without "tag").
type Node struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Outbound string `json:"outbound"`
	SubID    string `json:"subId,omitempty"`
}

func (n Node) fields() map[string]any {
	var m map[string]any
	_ = json.Unmarshal([]byte(n.Outbound), &m)
	return m
}

func (n Node) Type() string   { s, _ := n.fields()["type"].(string); return s }
func (n Node) Server() string { s, _ := n.fields()["server"].(string); return s }
func (n Node) Port() int      { f, _ := n.fields()["server_port"].(float64); return int(f) }

type Subscription struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	URL       string     `json:"url"`
	UpdatedAt *time.Time `json:"updatedAt,omitempty"`
}

type Mode string

const (
	ModeRule   Mode = "RULE"
	ModeGlobal Mode = "GLOBAL"
	ModeDirect Mode = "DIRECT"
)

type RuleType string

const (
	DomainSuffix  RuleType = "DOMAIN_SUFFIX"
	Domain        RuleType = "DOMAIN"
	DomainKeyword RuleType = "DOMAIN_KEYWORD"
	IPCIDR        RuleType = "IP_CIDR"
	GeoIP         RuleType = "GEOIP"
)

type RuleAction string

const (
	ActionProxy  RuleAction = "PROXY"
	ActionDirect RuleAction = "DIRECT"
	ActionReject RuleAction = "REJECT"
)

type Rule struct {
	ID     string     `json:"id"`
	Type   RuleType   `json:"type"`
	Value  string     `json:"value"`
	Action RuleAction `json:"action"`
}

const (
	DefaultDirectDNSGlobal = "1.1.1.1"
	DefaultDirectDNSChina  = "223.5.5.5"
)

func DefaultDirectDNS(homeCountry string) string {
	if NormalizeCountry(homeCountry) == "CN" {
		return DefaultDirectDNSChina
	}
	return DefaultDirectDNSGlobal
}

type Settings struct {
	// ISO country code for Smart mode direct routing; empty means off (no country bypass).
	HomeCountry         string `json:"homeCountry"`
	IPv6                bool   `json:"ipv6"`
	RemoteDNS           string `json:"remoteDns"`
	DirectDNS           string `json:"directDns"`
	DirectDNSCustomized bool   `json:"directDnsCustomized"`
	Language            string `json:"language"` // "", "en", "zh-Hans", "zh-Hant"
}

func (s Settings) EffectiveDirectDNS() string {
	trimmed := strings.TrimSpace(s.DirectDNS)
	fallback := DefaultDirectDNS(s.HomeCountry)
	if trimmed == "" {
		return fallback
	}
	if !s.DirectDNSCustomized && NormalizeCountry(s.HomeCountry) == "CN" && trimmed == DefaultDirectDNSGlobal {
		return DefaultDirectDNSChina
	}
	return trimmed
}

func (s *Settings) SetHomeCountry(code string) {
	s.HomeCountry = NormalizeCountry(code)
	if !s.DirectDNSCustomized {
		s.DirectDNS = DefaultDirectDNS(s.HomeCountry)
	}
}

func (s *Settings) UnmarshalJSON(data []byte) error {
	var raw struct {
		HomeCountry         string `json:"homeCountry"`
		BypassHome          *bool  `json:"bypassHome"`
		BypassChina         bool   `json:"bypassChina"`
		IPv6                bool   `json:"ipv6"`
		RemoteDNS           string `json:"remoteDns"`
		DirectDNS           string `json:"directDns"`
		DirectDNSCustomized *bool  `json:"directDnsCustomized"`
		Language            string `json:"language"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	home := NormalizeCountry(raw.HomeCountry)
	if home != "" {
		if raw.BypassHome != nil && !*raw.BypassHome {
			if raw.BypassChina {
				home = "CN"
			} else {
				home = ""
			}
		}
	} else if raw.BypassChina {
		home = "CN"
	}
	s.HomeCountry = home
	s.IPv6 = raw.IPv6
	s.RemoteDNS = raw.RemoteDNS
	rawDirect := strings.TrimSpace(raw.DirectDNS)
	fallback := DefaultDirectDNS(home)
	if raw.DirectDNSCustomized != nil {
		if rawDirect == "" {
			s.DirectDNS = fallback
		} else {
			s.DirectDNS = rawDirect
		}
		s.DirectDNSCustomized = *raw.DirectDNSCustomized
	} else if rawDirect == "" || (home == "CN" && rawDirect == DefaultDirectDNSGlobal) {
		// Upgrade v1.1.0–v1.1.2 CN users off Cloudflare UDP 53 onto mainland Alibaba DNS.
		s.DirectDNS = fallback
		s.DirectDNSCustomized = false
	} else {
		s.DirectDNS = rawDirect
		s.DirectDNSCustomized = rawDirect != fallback
	}
	s.Language = raw.Language
	return nil
}

type AppState struct {
	Nodes      []Node         `json:"nodes"`
	Subs       []Subscription `json:"subs"`
	SelectedID string         `json:"selectedId,omitempty"`
	Mode       Mode           `json:"mode"`
	Rules      []Rule         `json:"rules"`
	Settings   Settings       `json:"settings"`
}

func DefaultState() AppState {
	return AppState{
		Nodes: []Node{}, Subs: []Subscription{}, Rules: []Rule{}, Mode: ModeRule,
		Settings: Settings{RemoteDNS: "1.1.1.1", DirectDNS: "1.1.1.1"},
	}
}

func (s AppState) Selected() *Node {
	for i := range s.Nodes {
		if s.Nodes[i].ID == s.SelectedID {
			return &s.Nodes[i]
		}
	}
	if len(s.Nodes) > 0 {
		return &s.Nodes[0]
	}
	return nil
}

func NewID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
