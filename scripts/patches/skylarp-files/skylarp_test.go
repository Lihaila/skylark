package skylarp_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
)

func TestSingBoxSkylarpInboundOutboundEndToEnd(t *testing.T) {
	// 1. Local TCP echo target
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Pick a free UDP port for skylarp inbound
	tmpUDP, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	srvPort := tmpUDP.LocalAddr().(*net.UDPAddr).Port
	_ = tmpUDP.Close()

	// 2. Start sing-box Server with skylarp inbound
	srvJSON := fmt.Sprintf(`{
		"log": {"level": "error"},
		"inbounds": [{
			"type": "skylarp",
			"tag": "skylarp-in",
			"listen": "127.0.0.1",
			"listen_port": %d,
			"password": "singbox-skylarp-test-pw",
			"fec": {"enabled": true, "harq": true}
		}],
		"outbounds": [{"type": "direct", "tag": "direct"}]
	}`, srvPort)

	ctx := include.Context(context.Background())
	var srvOpts option.Options
	if err := json.UnmarshalContext(ctx, []byte(srvJSON), &srvOpts); err != nil {
		t.Fatalf("unmarshal server config: %v", err)
	}
	srvBox, err := box.New(box.Options{Context: ctx, Options: srvOpts})
	if err != nil {
		t.Fatalf("new server box: %v", err)
	}
	if err := srvBox.Start(); err != nil {
		t.Fatalf("start server box: %v", err)
	}
	defer srvBox.Close()

	// 3. Start sing-box Client with skylarp outbound
	cliJSON := fmt.Sprintf(`{
		"log": {"level": "error"},
		"outbounds": [{
			"type": "skylarp",
			"tag": "proxy",
			"server": "127.0.0.1",
			"server_port": %d,
			"password": "singbox-skylarp-test-pw",
			"look": "quic",
			"sni": "www.bing.com",
			"paths": 4,
			"fec": {"enabled": true, "harq": true},
			"up_mbps": 100
		}]
	}`, srvPort)

	var cliOpts option.Options
	if err := json.UnmarshalContext(ctx, []byte(cliJSON), &cliOpts); err != nil {
		t.Fatalf("unmarshal client config: %v", err)
	}
	cliBox, err := box.New(box.Options{Context: ctx, Options: cliOpts})
	if err != nil {
		t.Fatalf("new client box: %v", err)
	}
	if err := cliBox.Start(); err != nil {
		t.Fatalf("start client box: %v", err)
	}
	defer cliBox.Close()

	ob, loaded := cliBox.Outbound().Outbound("proxy")
	if !loaded {
		t.Fatal("proxy outbound not found")
	}

	dialCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conn, err := ob.DialContext(dialCtx, "tcp", M.ParseSocksaddr(ln.Addr().String()))
	if err != nil {
		t.Fatalf("sing-box skylarp DialContext failed: %v", err)
	}
	defer conn.Close()

	msg := bytes.Repeat([]byte("hello-skylarp-inside-singbox!"), 4096)
	go func() {
		_, _ = conn.Write(msg)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: got %d want %d", len(got), len(msg))
	}
}
