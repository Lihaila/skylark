package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Lihaila/skylarp/pkg/skylarp"
)

type fileConfig struct {
	Listen           string            `json:"listen"`
	ExtraListens     []string          `json:"extra_listens,omitempty"`
	Password         string            `json:"password,omitempty"`
	Users            map[string]string `json:"users,omitempty"`
	Fallback         string            `json:"fallback,omitempty"`
	AllowSNIFallback bool              `json:"allow_sni_fallback,omitempty"`
	FEC              *bool             `json:"fec,omitempty"`
	HARQ             *bool             `json:"harq,omitempty"`
	FECGen           int               `json:"fec_gen,omitempty"`
	DownMbps         int               `json:"down_mbps,omitempty"`
	MTU              int               `json:"mtu,omitempty"`
}

func main() {
	var (
		configPath = flag.String("config", "", "JSON config file path")
		listen     = flag.String("listen", ":55000", "UDP listen address")
		password   = flag.String("password", "", "Pre-shared password (or SKYLARP_PASSWORD env)")
		fallback   = flag.String("fallback", "www.bing.com:443", "QUIC active-probe fallback HTTP/3 target")
		allowSNI   = flag.Bool("allow-sni-fallback", false, "Relay prober QUIC traffic to ClientHello SNI")
		fecOn      = flag.Bool("fec", true, "Enable adaptive RLNC FEC")
		harqOn     = flag.Bool("harq", true, "Enable HARQ secondary repair")
		downMbps   = flag.Int("down", 0, "Download pacing ceiling in Mbps (0 = uncapped)")
		printLink  = flag.String("link", "", "Print skylarp:// share link for this host and exit")
		sni        = flag.String("sni", "www.bing.com", "SNI used in printed -link")
		name       = flag.String("name", "skylarp", "Node name used in printed -link")
		genSecret  = flag.Bool("gen-password", false, "Generate a strong random password and exit")
		pprofAddr  = flag.String("pprof", "", "Optional pprof HTTP listen address (e.g. 127.0.0.1:6060)")
	)
	flag.Parse()

	if *genSecret {
		var b [24]byte
		_, _ = rand.Read(b[:])
		fmt.Println(base64.RawURLEncoding.EncodeToString(b[:]))
		return
	}

	cfg := skylarp.ServerConfig{
		Listen:           *listen,
		Password:         *password,
		FallbackAddr:     *fallback,
		AllowSNIFallback: *allowSNI,
		FECEnabled:       *fecOn,
		HARQEnabled:      *harqOn,
		DownMbps:         *downMbps,
	}

	if *configPath != "" {
		raw, err := os.ReadFile(*configPath)
		if err != nil {
			log.Fatalf("read config: %v", err)
		}
		var fc fileConfig
		if err := json.Unmarshal(raw, &fc); err != nil {
			log.Fatalf("parse config: %v", err)
		}
		if fc.Listen != "" {
			cfg.Listen = fc.Listen
		}
		cfg.ExtraListens = fc.ExtraListens
		if fc.Password != "" {
			cfg.Password = fc.Password
		}
		if len(fc.Users) > 0 {
			cfg.Users = fc.Users
		}
		if fc.Fallback != "" {
			cfg.FallbackAddr = fc.Fallback
		}
		cfg.AllowSNIFallback = fc.AllowSNIFallback
		if fc.FEC != nil {
			cfg.FECEnabled = *fc.FEC
		}
		if fc.HARQ != nil {
			cfg.HARQEnabled = *fc.HARQ
		}
		if fc.FECGen > 0 {
			cfg.FECGen = fc.FECGen
		}
		if fc.DownMbps > 0 {
			cfg.DownMbps = fc.DownMbps
		}
		if fc.MTU > 0 {
			cfg.MTU = fc.MTU
		}
	}

	if cfg.Password == "" && len(cfg.Users) == 0 {
		cfg.Password = os.Getenv("SKYLARP_PASSWORD")
	}
	if cfg.Password == "" && len(cfg.Users) == 0 {
		log.Fatal("password is required (-password, -config, or SKYLARP_PASSWORD)")
	}

	if *printLink != "" {
		_, port, err := net.SplitHostPort(cfg.Listen)
		if err != nil || port == "" {
			port = "55000"
		}
		host := strings.TrimSpace(*printLink)
		if !strings.Contains(host, ":") {
			host = net.JoinHostPort(host, port)
		}
		pw := cfg.Password
		uid := ""
		if pw == "" {
			for k, v := range cfg.Users {
				uid, pw = k, v
				break
			}
		}
		cc := skylarp.DefaultClientConfig()
		cc.Server = host
		cc.UserID = uid
		cc.Password = pw
		cc.SNI = *sni
		cc.FECEnabled = cfg.FECEnabled
		cc.HARQEnabled = cfg.HARQEnabled
		cc.DownMbps = cfg.DownMbps
		fmt.Println(skylarp.FormatLink(cc, *name))
		return
	}

	srv, err := skylarp.NewServer(cfg)
	if err != nil {
		log.Fatalf("init server: %v", err)
	}
	if *pprofAddr != "" {
		go func() { _ = http.ListenAndServe(*pprofAddr, nil) }()
	}
	if err := srv.Start(); err != nil {
		log.Fatalf("start server: %v", err)
	}
	log.Printf("skylarp-server listening on %s (fec=%v harq=%v fallback=%s)",
		srv.LocalAddr(), cfg.FECEnabled, cfg.HARQEnabled, cfg.FallbackAddr)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			log.Printf("skylarp-server active_sessions=%d", srv.ActiveSessions())
		case sig := <-sigCh:
			log.Printf("skylarp-server shutting down (%v)", sig)
			_ = srv.Close()
			return
		}
	}
}
