package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Lihaila/skylarp/pkg/skylarp"
)

func main() {
	var (
		link     = flag.String("link", "", "skylarp:// share link")
		listen   = flag.String("socks", "127.0.0.1:10808", "Local SOCKS5 + HTTP CONNECT listen address")
		server   = flag.String("server", "", "Server host:port (if not using -link)")
		password = flag.String("password", "", "Password (if not using -link)")
		look     = flag.String("look", "quic", "Wire look: quic | tls | plain")
		sni      = flag.String("sni", "www.bing.com", "SNI for QUIC look")
		paths    = flag.Int("paths", 4, "Multipath UDP count")
		upMbps   = flag.Int("up", 0, "Upload pacing ceiling in Mbps")
	)
	flag.Parse()

	var cfg skylarp.ClientConfig
	if *link != "" {
		var err error
		cfg, _, err = skylarp.ParseLink(*link)
		if err != nil {
			log.Fatalf("parse link: %v", err)
		}
	} else {
		cfg = skylarp.DefaultClientConfig()
		cfg.Server = *server
		cfg.Password = *password
		if cfg.Password == "" {
			cfg.Password = os.Getenv("SKYLARP_PASSWORD")
		}
		cfg.Look = *look
		cfg.SNI = *sni
		cfg.Paths = *paths
		cfg.UpMbps = *upMbps
	}

	client, err := skylarp.NewClient(cfg)
	if err != nil {
		log.Fatalf("init client: %v", err)
	}
	defer client.Close()

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("listen %s: %v", *listen, err)
	}
	defer ln.Close()

	log.Printf("skylarp-cli proxy listening on %s -> %s (look=%s sni=%s paths=%d fec=%v harq=%v)",
		*listen, cfg.Server, cfg.Look, cfg.SNI, cfg.Paths, cfg.FECEnabled, cfg.HARQEnabled)

	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for range t.C {
			st := client.Stats()
			if st.Paths > 0 {
				log.Printf("stats pq=%v paths=%d srtt=%v loss=%.2f%% pmtu=%d drop=[%d,%d] streams=%d tx=%dKB rx=%dKB",
					st.PQActive, st.Paths, st.SRTT.Round(time.Millisecond), st.LossRate*100,
					st.PMTU, st.DropMin, st.DropMax, st.Streams, st.TxBytes/1024, st.RxBytes/1024)
			}
		}
	}()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleProxyConn(client, conn)
		}
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	st := client.Stats()
	log.Printf("final stats pq=%v paths=%d srtt=%v minrtt=%v loss=%.2f%% pmtu=%d drop=[%d,%d] tx=%dKB rx=%dKB",
		st.PQActive, st.Paths, st.SRTT.Round(time.Millisecond), st.MinRTT.Round(time.Millisecond),
		st.LossRate*100, st.PMTU, st.DropMin, st.DropMax, st.TxBytes/1024, st.RxBytes/1024)
	log.Println("shutting down...")
}

func handleProxyConn(client *skylarp.Client, conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		handleSOCKS5(client, conn, br)
		return
	}
	handleHTTP(client, conn, br)
}

func handleSOCKS5(client *skylarp.Client, conn net.Conn, br *bufio.Reader) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	_, _ = conn.Write([]byte{0x05, 0x00})

	var req [4]byte
	if _, err := io.ReadFull(br, req[:]); err != nil || req[1] != 0x01 {
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		lb, err := br.ReadByte()
		if err != nil {
			return
		}
		hb := make([]byte, lb)
		if _, err := io.ReadFull(br, hb); err != nil {
			return
		}
		host = string(hb)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		return
	}
	var pb [2]byte
	if _, err := io.ReadFull(br, pb[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(pb[:])
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	remote, err := client.DialContext(ctx, "tcp", target)
	cancel()
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()
	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

	relay(conn, br, remote)
}

func handleHTTP(client *skylarp.Client, conn net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	target := req.Host
	if !strings.Contains(target, ":") {
		if req.Method == http.MethodConnect {
			target = net.JoinHostPort(target, "443")
		} else {
			target = net.JoinHostPort(target, "80")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	remote, err := client.DialContext(ctx, "tcp", target)
	cancel()
	if err != nil {
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer remote.Close()

	if req.Method == http.MethodConnect {
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		relay(conn, br, remote)
		return
	}
	_ = req.Write(remote)
	relay(conn, br, remote)
}

func relay(local net.Conn, br *bufio.Reader, remote net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, 256*1024)
		_, _ = io.CopyBuffer(remote, br, buf)
		if cw, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 256*1024)
		_, _ = io.CopyBuffer(local, remote, buf)
		if tc, ok := local.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}
