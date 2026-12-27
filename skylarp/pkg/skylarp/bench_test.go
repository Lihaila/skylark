package skylarp_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/Lihaila/skylarp/pkg/skylarp"
)

type matrixRow struct {
	Label           string  `json:"label"`
	OneWayLossPct   float64 `json:"one_way_loss_pct"`
	RoundTripRawPct float64 `json:"round_trip_raw_loss_pct"`
	BaseRTTMs       int     `json:"base_rtt_ms"`
	JitterMs        int     `json:"jitter_ms"`
	TCPMbps         float64 `json:"tcp_mbps"`
	TCPDurationMs   int64   `json:"tcp_duration_ms"`
	UDPRawDelivery  float64 `json:"udp_raw_delivery_pct"`
	UDPFECDelivery  float64 `json:"udp_fec_delivery_pct"`
	PQActive        bool    `json:"pq_active"`
	MeasuredLossPct float64 `json:"measured_loss_pct"`
}

func TestAllModesAndConnectionMigration(t *testing.T) {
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

	srv, err := skylarp.NewServer(skylarp.ServerConfig{
		Listen:      "127.0.0.1:0",
		Password:    "multi-mode-test-key",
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

	for _, mode := range []string{"quic", "tls", "plain"} {
		t.Run("mode_"+mode, func(t *testing.T) {
			cfg := skylarp.DefaultClientConfig()
			cfg.Server = srv.LocalAddr().String()
			cfg.Password = "multi-mode-test-key"
			cfg.Look = mode
			cfg.SNI = "www.bing.com"
			cfg.Paths = 4
			cfg.PQEnabled = true

			cli, err := skylarp.NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer cli.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			conn, err := cli.DialContext(ctx, "tcp", tcpLn.Addr().String())
			if err != nil {
				t.Fatalf("mode %s dial failed: %v", mode, err)
			}
			defer conn.Close()

			part1 := bytes.Repeat([]byte("before-wifi-to-5g-migration-"), 512)
			part2 := bytes.Repeat([]byte("after-wifi-to-5g-migration!!"), 512)

			if _, err := conn.Write(part1); err != nil {
				t.Fatal(err)
			}
			// Simulate mobile Wi-Fi -> 5G network handoff mid-stream!
			if err := cli.Migrate(ctx); err != nil {
				t.Fatalf("Migrate failed: %v", err)
			}
			if _, err := conn.Write(part2); err != nil {
				t.Fatal(err)
			}
			if cw, ok := conn.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}

			got, err := io.ReadAll(conn)
			if err != nil {
				t.Fatalf("mode %s ReadAll after Migrate failed: %v", mode, err)
			}
			want := append(part1, part2...)
			if !bytes.Equal(got, want) {
				t.Fatalf("mode %s integrity mismatch after migration: got %d want %d", mode, len(got), len(want))
			}
			t.Logf("mode=%s mid-stream Wi-Fi<->5G migration PASS (%d bytes intact, pq=%v)", mode, len(got), cli.Stats().PQActive)
		})
	}
}

func TestDropWindowAutoAvoidance(t *testing.T) {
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

	srv, err := skylarp.NewServer(skylarp.ServerConfig{
		Listen:      "127.0.0.1:0",
		Password:    "drop-window-secret",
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

	// Middlebox silently drops EVERY UDP packet between 320 and 420 bytes!
	imp := startBadPathProxy(t, srv.LocalAddr().String(), 0.0, 15*time.Millisecond, 5*time.Millisecond, 320, 420)
	defer imp.Close()

	cfg := skylarp.DefaultClientConfig()
	cfg.Server = imp.Addr()
	cfg.Password = "drop-window-secret"
	cfg.Look = "quic"
	cfg.Paths = 2
	cfg.Calibrate = true

	cli, err := skylarp.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Open an initial small stream to trigger session setup + calibration
	c0, err := cli.DialContext(ctx, "tcp", tcpLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = c0.Close()
	time.Sleep(900 * time.Millisecond)

	st := cli.Stats()
	t.Logf("Drop-window calibration result: pmtu=%d drop=[%d, %d]", st.PMTU, st.DropMin, st.DropMax)
	if st.DropMin == 0 || st.DropMax == 0 {
		t.Fatalf("expected shaper to detect [320, 420] drop window, got [%d, %d]", st.DropMin, st.DropMax)
	}

	// Now send 320-byte chunks (exact middle of the drop window!) -> shaper pads them past 420B!
	conn, err := cli.DialContext(ctx, "tcp", tcpLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	msg := bytes.Repeat([]byte("A"), 330)
	for i := 0; i < 10; i++ {
		if _, err := conn.Write(msg); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatalf("chunk %d inside drop window failed: %v", i, err)
		}
	}
	t.Logf("10/10 packets inside middlebox drop window [320, 420] delivered cleanly via AEAD pad-up!")
}

func TestWeakNetworkMatrix(t *testing.T) {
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

	scenarios := []struct {
		label   string
		loss    float64
		oneWay  time.Duration
		jitter  time.Duration
	}{
		{"Clean (0% loss, 40ms RTT)", 0.00, 20 * time.Millisecond, 4 * time.Millisecond},
		{"Moderate (5% loss, 100ms RTT)", 0.05, 50 * time.Millisecond, 15 * time.Millisecond},
		{"Harsh (10% loss, 140ms RTT)", 0.10, 70 * time.Millisecond, 25 * time.Millisecond},
		{"Extreme (15% loss, 160ms RTT)", 0.15, 80 * time.Millisecond, 30 * time.Millisecond},
	}

	var rows []matrixRow
	for _, sc := range scenarios {
		srv, err := skylarp.NewServer(skylarp.ServerConfig{
			Listen:      "127.0.0.1:0",
			Password:    "matrix-bench-secret",
			FECEnabled:  true,
			HARQEnabled: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.Start(); err != nil {
			t.Fatal(err)
		}

		imp := startBadPathProxy(t, srv.LocalAddr().String(), sc.loss, sc.oneWay, sc.jitter, 0, 0)

		// 1) Measure skylarp with FEC+HARQ + 4-path multipath + QUIC mimicry
		cfg := skylarp.DefaultClientConfig()
		cfg.Server = imp.Addr()
		cfg.Password = "matrix-bench-secret"
		cfg.Look = "quic"
		cfg.SNI = "www.bing.com"
		cfg.Paths = 4
		cfg.FECEnabled = true
		cfg.HARQEnabled = true
		cfg.PQEnabled = true

		cli, err := skylarp.NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)

		// TCP 512 KiB bidirectional echo (1 MiB transferred)
		const tcpSize = 512 * 1024
		payload := make([]byte, tcpSize)
		rand.New(rand.NewSource(777)).Read(payload)
		wantSum := sha256.Sum256(payload)

		conn, err := cli.DialContext(ctx, "tcp", tcpLn.Addr().String())
		if err != nil {
			t.Fatalf("%s dial failed: %v", sc.label, err)
		}
		t0 := time.Now()
		go func() {
			_, _ = conn.Write(payload)
			if cw, ok := conn.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}()
		got, err := io.ReadAll(conn)
		_ = conn.Close()
		elapsed := time.Since(t0)
		if err != nil {
			t.Fatalf("%s read failed: %v", sc.label, err)
		}
		gotSum := sha256.Sum256(got)
		if !bytes.Equal(gotSum[:], wantSum[:]) {
			t.Fatalf("%s sha256 mismatch", sc.label)
		}
		mbps := float64(tcpSize*2*8) / elapsed.Seconds() / 1e6

		// Let loss telemetry settle cleanly before UDP FEC measurement
		time.Sleep(400 * time.Millisecond)
		st := cli.Stats()

		// UDP 100 datagrams with FEC+HARQ
		udpFECPct := measureUDPDelivery(t, ctx, cli, udpEcho.LocalAddr(), 100)

		cli.Close()

		// 2) Measure baseline UDP WITHOUT FEC/HARQ over the exact same badPathProxy
		cfgNoFEC := skylarp.DefaultClientConfig()
		cfgNoFEC.Server = imp.Addr()
		cfgNoFEC.Password = "matrix-bench-secret"
		cfgNoFEC.Look = "quic"
		cfgNoFEC.Paths = 1
		cfgNoFEC.FECEnabled = false
		cfgNoFEC.HARQEnabled = false
		cliRaw, err := skylarp.NewClient(cfgNoFEC)
		if err != nil {
			t.Fatal(err)
		}
		udpRawPct := measureUDPDelivery(t, ctx, cliRaw, udpEcho.LocalAddr(), 100)
		cliRaw.Close()

		cancel()
		imp.Close()
		srv.Close()

		rtRawLoss := (1.0 - (1.0-sc.loss)*(1.0-sc.loss)) * 100.0
		row := matrixRow{
			Label:           sc.label,
			OneWayLossPct:   sc.loss * 100,
			RoundTripRawPct: rtRawLoss,
			BaseRTTMs:       int((sc.oneWay * 2).Milliseconds()),
			JitterMs:        int(sc.jitter.Milliseconds()),
			TCPMbps:         mbps,
			TCPDurationMs:   elapsed.Milliseconds(),
			UDPRawDelivery:  udpRawPct,
			UDPFECDelivery:  udpFECPct,
			PQActive:        st.PQActive,
			MeasuredLossPct: st.LossRate * 100,
		}
		rows = append(rows, row)
		t.Logf("%-32s | TCP: %5.2f Mbps (%4dms) | UDP Raw: %5.1f%% -> FEC+HARQ: %5.1f%% | PQ=%v",
			row.Label, row.TCPMbps, row.TCPDurationMs, row.UDPRawDelivery, row.UDPFECDelivery, row.PQActive)
	}

	if outPath := os.Getenv("SKYLARP_BENCH_JSON"); outPath != "" {
		raw, _ := json.MarshalIndent(rows, "", "  ")
		_ = os.WriteFile(outPath, raw, 0644)
	}
}

func measureUDPDelivery(t *testing.T, ctx context.Context, cli *skylarp.Client, target net.Addr, count int) float64 {
	t.Helper()
	pc, err := cli.ListenPacket(ctx)
	if err != nil {
		t.Fatalf("ListenPacket failed: %v", err)
	}
	defer pc.Close()

	seen := make(map[string]bool)
	var mu sync.Mutex
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1024)
		for {
			_ = pc.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			mu.Lock()
			seen[string(buf[:n])] = true
			c := len(seen)
			mu.Unlock()
			if c == count {
				return
			}
		}
	}()

	for i := 0; i < count; i++ {
		msg := fmt.Sprintf("bench-udp-%04d-payload-verification-bytes", i)
		_, _ = pc.WriteTo([]byte(msg), target)
		time.Sleep(4 * time.Millisecond)
	}
	<-done
	mu.Lock()
	got := len(seen)
	mu.Unlock()
	return float64(got) * 100.0 / float64(count)
}
