package skylarp_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lihaila/skylarp/pkg/skylarp"
)

// badPathProxy simulates an impaired international UDP link between client and server:
// configurable packet loss, base RTT + jitter/reordering, and optional packet-size drop window.
type badPathProxy struct {
	listenConn *net.UDPConn
	serverAddr *net.UDPAddr
	lossRate   float64
	oneWayMin  time.Duration
	jitterMax  time.Duration
	dropMin    int
	dropMax    int

	mu      sync.Mutex
	clients map[string]*net.UDPConn
	closed  atomic.Bool
}

func startBadPathProxy(t *testing.T, serverAddr string, lossRate float64, oneWayMin, jitterMax time.Duration, dropMin, dropMax int) *badPathProxy {
	t.Helper()
	sa, err := net.ResolveUDPAddr("udp", serverAddr)
	if err != nil {
		t.Fatal(err)
	}
	lc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	p := &badPathProxy{
		listenConn: lc,
		serverAddr: sa,
		lossRate:   lossRate,
		oneWayMin:  oneWayMin,
		jitterMax:  jitterMax,
		dropMin:    dropMin,
		dropMax:    dropMax,
		clients:    make(map[string]*net.UDPConn),
	}
	go p.loop()
	return p
}

func (p *badPathProxy) Addr() string { return p.listenConn.LocalAddr().String() }

func (p *badPathProxy) Close() {
	p.closed.Store(true)
	_ = p.listenConn.Close()
	p.mu.Lock()
	for _, c := range p.clients {
		_ = c.Close()
	}
	p.mu.Unlock()
}

func (p *badPathProxy) shouldDrop(n int, rng *rand.Rand) bool {
	if p.dropMin > 0 && n >= p.dropMin && n <= p.dropMax {
		return true
	}
	return rng.Float64() < p.lossRate
}

func (p *badPathProxy) delay(rng *rand.Rand) time.Duration {
	if p.jitterMax <= 0 {
		return p.oneWayMin
	}
	return p.oneWayMin + time.Duration(rng.Int63n(int64(p.jitterMax)))
}

func (p *badPathProxy) loop() {
	buf := make([]byte, 2048)
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	for {
		n, caddr, err := p.listenConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if p.shouldDrop(n, rng) {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])

		key := caddr.String()
		p.mu.Lock()
		up, ok := p.clients[key]
		if !ok {
			var derr error
			up, derr = net.DialUDP("udp", nil, p.serverAddr)
			if derr != nil {
				p.mu.Unlock()
				continue
			}
			p.clients[key] = up
			go p.reverseLoop(up, caddr)
		}
		p.mu.Unlock()

		d := p.delay(rng)
		time.AfterFunc(d, func() {
			if !p.closed.Load() {
				_, _ = up.Write(pkt)
			}
		})
	}
}

func (p *badPathProxy) reverseLoop(up *net.UDPConn, caddr *net.UDPAddr) {
	buf := make([]byte, 2048)
	rng := rand.New(rand.NewSource(time.Now().UnixNano() + 999))
	for {
		n, err := up.Read(buf)
		if err != nil {
			return
		}
		if p.shouldDrop(n, rng) {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		d := p.delay(rng)
		time.AfterFunc(d, func() {
			if !p.closed.Load() {
				_, _ = p.listenConn.WriteToUDP(pkt, caddr)
			}
		})
	}
}

func TestLinkParseAndFormat(t *testing.T) {
	raw := "skylarp://mySecret123@166.88.101.67:55000?look=quic&sni=www.bing.com&paths=4&fec=1&harq=1&up=50&down=200#Evox-LA"
	cfg, name, err := skylarp.ParseLink(raw)
	if err != nil {
		t.Fatal(err)
	}
	if name != "Evox-LA" || cfg.Password != "mySecret123" || cfg.SNI != "www.bing.com" || cfg.UpMbps != 50 || cfg.DownMbps != 200 {
		t.Fatalf("unexpected parsed config: %+v name=%q", cfg, name)
	}
	rebuilt := skylarp.FormatLink(cfg, name)
	cfg2, name2, err := skylarp.ParseLink(rebuilt)
	if err != nil || name2 != name || cfg2.Password != cfg.Password || cfg2.SNI != cfg.SNI {
		t.Fatalf("roundtrip link mismatch: %s err=%v", rebuilt, err)
	}
}

func TestWeakNetworkEndToEnd(t *testing.T) {
	// 1. Start local TCP echo/sink server (target beyond tunnel)
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 2. Start local UDP echo server (target beyond tunnel)
	udpEcho, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, ra, err := udpEcho.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(buf[:n], ra)
		}
	}()

	// 3. Start skylarp Server
	srv, err := skylarp.NewServer(skylarp.ServerConfig{
		Listen:      "127.0.0.1:0",
		Password:    "super-strong-skylarp-key",
		FECEnabled:  true,
		HARQEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 4. Put a harsh 8% bidirectional loss + 60ms RTT + 20ms jitter proxy in front of server!
	imp := startBadPathProxy(t, srv.LocalAddr().String(), 0.08, 30*time.Millisecond, 20*time.Millisecond, 0, 0)
	defer imp.Close()
	t.Logf("server=%s proxy=%s tcp=%s udp=%s", srv.LocalAddr(), imp.Addr(), tcpLn.Addr(), udpEcho.LocalAddr())

	// 5. Verify active-probe resistance (random garbage gets 0 bytes back)
	probeConn, err := net.DialUDP("udp", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = probeConn.Write([]byte("GET / HTTP/1.1\r\nHost: probe\r\n\r\n"))
	_ = probeConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	var pbuf [64]byte
	if n, err := probeConn.Read(pbuf[:]); err == nil && n > 0 {
		t.Fatalf("server responded %d bytes to garbage probe!", n)
	}
	_ = probeConn.Close()

	// 6. Test QUIC mimicry + 4-path multipath + FEC + HARQ + ML-KEM-768 PQ upgrade
	cfg := skylarp.DefaultClientConfig()
	cfg.Server = imp.Addr()
	cfg.Password = "super-strong-skylarp-key"
	cfg.Look = "quic"
	cfg.SNI = "www.bing.com"
	cfg.Paths = 4
	cfg.FECEnabled = true
	cfg.HARQEnabled = true
	cfg.PQEnabled = true

	client, err := skylarp.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 7. Stream bulk transfer test (512 KiB bidirectional echo under 8% each-way loss!)
	const payloadSize = 512 * 1024
	payload := make([]byte, payloadSize)
	rand.New(rand.NewSource(12345)).Read(payload)
	wantHash := sha256.Sum256(payload)

	conn, err := client.DialContext(ctx, "tcp", tcpLn.Addr().String())
	if err != nil {
		t.Fatalf("DialContext failed under 8%% loss: %v", err)
	}

	start := time.Now()
	errCh := make(chan error, 1)
	go func() {
		_, werr := conn.Write(payload)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		errCh <- werr
	}()

	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("Write failed: %v", werr)
	}
	elapsed := time.Since(start)
	gotHash := sha256.Sum256(got)
	if !bytes.Equal(gotHash[:], wantHash[:]) {
		t.Fatalf("stream integrity mismatch: got %d bytes want %d bytes", len(got), payloadSize)
	}
	mbps := float64(payloadSize*2*8) / elapsed.Seconds() / 1e6
	t.Logf("TCP Stream (8%% each-way loss, 60-100ms RTT): 512KiB echo in %v (%.2f Mbps aggregate)", elapsed.Round(time.Millisecond), mbps)

	// 8. Verify PQ ML-KEM-768 upgrade completed seamlessly in the background
	pqDeadline := time.Now().Add(1500 * time.Millisecond)
	st := client.Stats()
	for !st.PQActive && time.Now().Before(pqDeadline) {
		time.Sleep(50 * time.Millisecond)
		st = client.Stats()
	}
	t.Logf("Session stats: pq=%v paths=%d srtt=%v loss=%.2f%% pmtu=%d", st.PQActive, st.Paths, st.SRTT, st.LossRate*100, st.PMTU)
	if !st.PQActive {
		t.Fatalf("expected ML-KEM-768 post-quantum epoch 1 to be active")
	}

	// 9. UDP over FEC + HARQ test (64 datagrams under 8% each-way loss -> high recovery rate!)
	pc, err := client.ListenPacket(ctx)
	if err != nil {
		t.Fatalf("ListenPacket failed: %v", err)
	}
	defer pc.Close()

	const udpCount = 64
	received := make(map[string]bool)
	var recMu sync.Mutex
	doneRead := make(chan struct{})
	go func() {
		defer close(doneRead)
		rbuf := make([]byte, 1024)
		for {
			_ = pc.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
			n, _, rerr := pc.ReadFrom(rbuf)
			if rerr != nil {
				return
			}
			recMu.Lock()
			received[string(rbuf[:n])] = true
			cnt := len(received)
			recMu.Unlock()
			if cnt == udpCount {
				return
			}
		}
	}()

	for i := 0; i < udpCount; i++ {
		msg := fmt.Sprintf("udp-fec-pkt-%03d-payload-data", i)
		if _, err := pc.WriteTo([]byte(msg), udpEcho.LocalAddr()); err != nil {
			t.Fatalf("UDP WriteTo failed: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	<-doneRead
	recMu.Lock()
	gotUDP := len(received)
	recMu.Unlock()
	t.Logf("UDP FEC+HARQ (8%% each-way = ~15.4%% round-trip raw loss): %d/%d (%.1f%%) delivered",
		gotUDP, udpCount, float64(gotUDP)*100/float64(udpCount))
	if gotUDP < 58 { // Without FEC, 15.4% RT loss gives ~54/64; with FEC+HARQ expect >= 58-64/64
		t.Fatalf("expected >=58/%d UDP packets recovered via FEC+HARQ, got %d", udpCount, gotUDP)
	}
}
