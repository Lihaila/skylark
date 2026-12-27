package skylarp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Lihaila/skylarp/internal/fec"
	"github.com/Lihaila/skylarp/internal/mimic"
	"github.com/Lihaila/skylarp/internal/profile"
	"github.com/Lihaila/skylarp/internal/shaper"
)

// ListenPacketFunc injects platform-aware UDP socket creation (e.g. sing-box dialer.ListenPacket
// which applies Android VpnService.protect() and iOS interface binding).
type ListenPacketFunc func(ctx context.Context, serverAddr string) (net.PacketConn, error)

// ClientConfig configures a skylarp Client.
type ClientConfig struct {
	Server      string   // primary host:port
	ServerPorts []string // optional port hopping ranges e.g. ["55000:55099"]
	Also        []string // optional additional endpoints (e.g. IPv6 or backup relay)
	UserID      string   // optional user ID for multi-user servers
	Password    string   // pre-shared secret

	Look        string // "quic" (default), "tls", "plain"
	SNI         string // SNI for QUIC look (default "www.bing.com")
	Paths       int    // multipath count (default 4; 2 on with_low_memory)
	FECEnabled  bool
	FECGen      int
	FECMin      int
	FECTarget   float64
	HARQEnabled bool
	PQEnabled   bool
	Calibrate   bool
	MTU         int
	UpMbps      int // upload pacing ceiling (0 = uncapped)
	DownMbps    int // hint for receive window scaling
	IdleTimeout time.Duration

	ListenPacket ListenPacketFunc
}

// ServerConfig configures a skylarp Server.
type ServerConfig struct {
	Listen       string            // primary UDP listen addr e.g. ":55000"
	ExtraListens []string          // optional additional listen addrs
	Password     string            // single-user password (maps to user "")
	Users        map[string]string // multi-user map userID -> password
	FallbackAddr string            // upstream HTTP/3 site for QUIC active-probe fallback (default "www.bing.com:443")
	AllowSNIFallback bool
	FECEnabled   bool
	FECGen       int
	FECMin       int
	FECTarget    float64
	HARQEnabled  bool
	DownMbps     int // server -> client pacing ceiling (0 = uncapped)
	MTU          int
	IdleTimeout  time.Duration
}

// DefaultClientConfig returns recommended defaults for bad international paths.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Look:        string(mimic.ModeQUIC),
		SNI:         "www.bing.com",
		Paths:       profile.DefaultPaths,
		FECEnabled:  true,
		FECGen:      fec.DefaultGenSize,
		FECMin:      0,
		FECTarget:   0.001,
		HARQEnabled: true,
		PQEnabled:   true,
		Calibrate:   true,
		MTU:         shaper.DefaultMTU,
		IdleTimeout: 120 * time.Second,
	}
}

func (c *ClientConfig) normalize() error {
	if c.Server == "" {
		return errors.New("skylarp: missing server address")
	}
	if c.Password == "" {
		return errors.New("skylarp: missing password")
	}
	if c.Look == "" {
		c.Look = string(mimic.ModeQUIC)
	}
	if c.SNI == "" {
		c.SNI = "www.bing.com"
	}
	if c.Paths <= 0 {
		c.Paths = profile.DefaultPaths
	}
	if profile.LowMemory && c.Paths > 3 {
		c.Paths = 3
	}
	if c.Paths > 8 {
		c.Paths = 8
	}
	if c.FECGen <= 0 {
		c.FECGen = fec.DefaultGenSize
	}
	if c.FECTarget <= 0 {
		c.FECTarget = 0.001
	}
	if c.MTU <= 0 {
		c.MTU = shaper.DefaultMTU
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = 120 * time.Second
	}
	return nil
}

// ParseLink parses a skylarp:// share URI into ClientConfig and node name.
// Format: skylarp://[user:]password@host:port?look=quic&sni=www.bing.com&paths=4&fec=1&harq=1&up=50&down=200#Name
func ParseLink(raw string) (ClientConfig, string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ClientConfig{}, "", err
	}
	if !strings.EqualFold(u.Scheme, "skylarp") {
		return ClientConfig{}, "", fmt.Errorf("skylarp: unsupported link scheme %q", u.Scheme)
	}
	cfg := DefaultClientConfig()
	if u.Host == "" {
		return ClientConfig{}, "", errors.New("skylarp: link missing host:port")
	}
	if _, _, err := net.SplitHostPort(u.Host); err != nil {
		cfg.Server = net.JoinHostPort(u.Host, "55000")
	} else {
		cfg.Server = u.Host
	}

	if u.User != nil {
		if pw, hasPw := u.User.Password(); hasPw {
			cfg.UserID = u.User.Username()
			cfg.Password = pw
		} else {
			cfg.Password = u.User.Username()
		}
	}

	q := u.Query()
	if v := q.Get("look"); v != "" {
		cfg.Look = strings.ToLower(v)
	} else if v := q.Get("obfs"); v != "" {
		cfg.Look = strings.ToLower(v)
	}
	if v := q.Get("sni"); v != "" {
		cfg.SNI = v
	}
	if v := q.Get("paths"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.Paths = n
		}
	}
	if v := q.Get("fec"); v != "" {
		cfg.FECEnabled = v == "1" || strings.EqualFold(v, "true")
	}
	if v := q.Get("harq"); v != "" {
		cfg.HARQEnabled = v == "1" || strings.EqualFold(v, "true")
	}
	if v := q.Get("pq"); v != "" {
		cfg.PQEnabled = v == "1" || strings.EqualFold(v, "true")
	}
	if v := q.Get("up"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			cfg.UpMbps = n
		}
	}
	if v := q.Get("down"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			cfg.DownMbps = n
		}
	}
	if v := q.Get("ports"); v != "" {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				cfg.ServerPorts = append(cfg.ServerPorts, p)
			}
		}
	}
	if v := q.Get("also"); v != "" {
		for _, a := range strings.Split(v, ",") {
			if a = strings.TrimSpace(a); a != "" {
				cfg.Also = append(cfg.Also, a)
			}
		}
	}
	if err := cfg.normalize(); err != nil {
		return ClientConfig{}, "", err
	}
	return cfg, u.Fragment, nil
}

// FormatLink serializes a ClientConfig into a skylarp:// share URI.
func FormatLink(cfg ClientConfig, name string) string {
	var userInfo *url.Userinfo
	if cfg.UserID != "" {
		userInfo = url.UserPassword(cfg.UserID, cfg.Password)
	} else {
		userInfo = url.User(cfg.Password)
	}
	q := url.Values{}
	if cfg.Look != "" {
		q.Set("look", cfg.Look)
	}
	if cfg.Look == string(mimic.ModeQUIC) && cfg.SNI != "" {
		q.Set("sni", cfg.SNI)
	}
	if cfg.Paths > 0 {
		q.Set("paths", strconv.Itoa(cfg.Paths))
	}
	if cfg.FECEnabled {
		q.Set("fec", "1")
	} else {
		q.Set("fec", "0")
	}
	if cfg.HARQEnabled {
		q.Set("harq", "1")
	}
	if cfg.UpMbps > 0 {
		q.Set("up", strconv.Itoa(cfg.UpMbps))
	}
	if cfg.DownMbps > 0 {
		q.Set("down", strconv.Itoa(cfg.DownMbps))
	}
	if len(cfg.ServerPorts) > 0 {
		q.Set("ports", strings.Join(cfg.ServerPorts, ","))
	}
	if len(cfg.Also) > 0 {
		q.Set("also", strings.Join(cfg.Also, ","))
	}
	u := &url.URL{
		Scheme:   "skylarp",
		User:     userInfo,
		Host:     cfg.Server,
		RawQuery: q.Encode(),
		Fragment: name,
	}
	return u.String()
}
