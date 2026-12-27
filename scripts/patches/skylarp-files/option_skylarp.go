package option

import "github.com/sagernet/sing/common/json/badoption"

type SkylarpUser struct {
	Name     string `json:"name,omitempty"`
	Password string `json:"password,omitempty"`
}

type SkylarpFECOptions struct {
	Enabled *bool   `json:"enabled,omitempty"`
	Gen     int     `json:"gen,omitempty"`
	Min     int     `json:"min,omitempty"`
	Target  float64 `json:"target,omitempty"`
	HARQ    *bool   `json:"harq,omitempty"`
}

type SkylarpOutboundOptions struct {
	DialerOptions
	ServerOptions
	ServerPorts badoption.Listable[string] `json:"server_ports,omitempty"`
	Also        badoption.Listable[string] `json:"also,omitempty"`
	UserID      string                     `json:"user_id,omitempty"`
	Password    string                     `json:"password,omitempty"`
	Look        string                     `json:"look,omitempty"`
	SNI         string                     `json:"sni,omitempty"`
	Paths       int                        `json:"paths,omitempty"`
	FEC         *SkylarpFECOptions         `json:"fec,omitempty"`
	PQ          *bool                      `json:"pq,omitempty"`
	Calibrate   *bool                      `json:"calibrate,omitempty"`
	MTU         int                        `json:"mtu,omitempty"`
	UpMbps      int                        `json:"up_mbps,omitempty"`
	DownMbps    int                        `json:"down_mbps,omitempty"`
	IdleTimeout badoption.Duration         `json:"idle_timeout,omitempty"`
	Network     NetworkList                `json:"network,omitempty"`
}

type SkylarpInboundOptions struct {
	ListenOptions
	Password         string             `json:"password,omitempty"`
	Users            []SkylarpUser      `json:"users,omitempty"`
	Fallback         string             `json:"fallback,omitempty"`
	AllowSNIFallback bool               `json:"allow_sni_fallback,omitempty"`
	FEC              *SkylarpFECOptions `json:"fec,omitempty"`
	DownMbps         int                `json:"down_mbps,omitempty"`
	MTU              int                `json:"mtu,omitempty"`
	IdleTimeout      badoption.Duration `json:"idle_timeout,omitempty"`
}
