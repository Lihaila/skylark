package skylarp

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	scrypto "github.com/Lihaila/skylarp/internal/crypto"
	"github.com/Lihaila/skylarp/internal/frame"
	"github.com/Lihaila/skylarp/internal/mimic"
	"github.com/Lihaila/skylarp/internal/multipath"
	"github.com/Lihaila/skylarp/internal/session"
)

// Client manages a persistent, auto-reconnecting, multipath skylarp session.
type Client struct {
	cfg   ClientConfig
	entry *scrypto.UserEntry
	mode  mimic.Mode

	mu            sync.Mutex
	sess          *session.Session
	keepIdle      bool
	closed        bool
	endpoints     []*net.UDPAddr
}

func NewClient(cfg ClientConfig) (*Client, error) {
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	entry, err := scrypto.NewUserEntry(cfg.UserID, cfg.Password)
	if err != nil {
		return nil, err
	}
	mode := mimic.Mode(cfg.Look)
	switch mode {
	case mimic.ModeQUIC, mimic.ModeTLS, mimic.ModePlain:
	default:
		return nil, errors.New("skylarp: unsupported look/obfs mode: " + cfg.Look)
	}
	return &Client{
		cfg:   cfg,
		entry: entry,
		mode:  mode,
	}, nil
}

// DialContext opens a reliable paced stream through skylarp to network/address (TCP).
func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if strings.HasPrefix(network, "udp") {
		pc, err := c.ListenPacket(ctx)
		if err != nil {
			return nil, err
		}
		host, portStr, err := net.SplitHostPort(address)
		if err != nil {
			_ = pc.Close()
			return nil, err
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			_ = pc.Close()
			return nil, err
		}
		return &boundUDPConn{
			PacketConn: pc,
			target:     session.FrameAddr{Addr: frame.Addr{Host: host, Port: uint16(port)}},
		}, nil
	}

	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, frame.ErrInvalidAddr
	}
	sess, err := c.getOrConnect(ctx)
	if err != nil {
		return nil, err
	}
	return sess.OpenStream(ctx, frame.Addr{Host: host, Port: uint16(port)})
}

// ListenPacket opens a multiplexed FEC+HARQ-protected UDP association over skylarp.
func (c *Client) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	sess, err := c.getOrConnect(ctx)
	if err != nil {
		return nil, err
	}
	return sess.OpenUDP()
}

// Stats returns live telemetry of the active session (or zero Stats if disconnected).
func (c *Client) Stats() session.Stats {
	c.mu.Lock()
	s := c.sess
	c.mu.Unlock()
	if s == nil {
		return session.Stats{}
	}
	return s.Stats()
}

// Migrate handles network interface changes (e.g. Wi-Fi <-> 5G) seamlessly:
// replaces all underlying UDP sockets while keeping the logical session & active TCP streams alive!
func (c *Client) Migrate(ctx context.Context) error {
	c.mu.Lock()
	s := c.sess
	c.mu.Unlock()
	if s == nil || s.IsClosed() {
		return nil
	}
	for _, p := range s.Paths().AllPaths() {
		remote := p.RemoteAddr()
		if remote == nil {
			continue
		}
		newConn, err := c.openUDPSocket(ctx, remote.String())
		if err != nil {
			continue
		}
		p.SetConn(newConn)
		go c.readPathLoop(s, p, newConn)
	}
	return nil
}

// SetKeepIdleConnections configures whether idle connections are kept alive (mobile battery hook).
func (c *Client) SetKeepIdleConnections(keep bool) {
	c.mu.Lock()
	c.keepIdle = keep
	c.mu.Unlock()
}

// CloseIdleConnections drops the current session if no streams are open.
func (c *Client) CloseIdleConnections() {
	c.mu.Lock()
	s := c.sess
	if s != nil && s.Stats().Streams == 0 {
		c.sess = nil
		c.mu.Unlock()
		_ = s.Close()
		return
	}
	c.mu.Unlock()
}

// Close tears down the client and active session.
func (c *Client) Close() error {
	c.mu.Lock()
	c.closed = true
	s := c.sess
	c.sess = nil
	c.mu.Unlock()
	if s != nil {
		return s.Close()
	}
	return nil
}

func (c *Client) getOrConnect(ctx context.Context) (*session.Session, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, session.ErrSessionClosed
	}
	if c.sess != nil && !c.sess.IsClosed() {
		s := c.sess
		c.mu.Unlock()
		return s, nil
	}
	c.mu.Unlock()

	return c.connect(ctx)
}

func (c *Client) connect(ctx context.Context) (*session.Session, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, session.ErrSessionClosed
	}
	if c.sess != nil && !c.sess.IsClosed() {
		return c.sess, nil
	}

	endpoints, err := c.resolveEndpoints()
	if err != nil {
		return nil, err
	}
	primary := endpoints[0]

	// 1. Open primary UDP socket for 1-RTT handshake
	primaryConn, err := c.openUDPSocket(ctx, primary.String())
	if err != nil {
		return nil, err
	}

	var flags uint32 = scrypto.FlagStreams
	if c.cfg.FECEnabled {
		flags |= scrypto.FlagFEC
	}
	if c.cfg.HARQEnabled {
		flags |= scrypto.FlagHARQ
	}
	if c.cfg.PQEnabled {
		flags |= scrypto.FlagPQ
	}

	// Perform 1-RTT handshake with bounded retries.
	// Generate a fresh ephemeral ClientHello on each retry (so server anti-replay SeenKeyCache
	// never rejects retries after lost ServerHello), and retain all in-flight attempts so a
	// delayed ServerHello from an earlier attempt still completes the handshake cleanly.
	type pendingAttempt struct {
		ch   *scrypto.ClientHandshake
		dcid [8]byte
	}
	var pending []pendingAttempt

	deadline := time.Now().Add(8 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}

	var sc *scrypto.SessionCipher
	buf := make([]byte, 2048)
	for attempt := 0; attempt < 12 && sc == nil; attempt++ {
		if time.Now().After(deadline) {
			break
		}
		chState, chRaw, herr := scrypto.NewClientHandshake(c.entry, flags, time.Now())
		if herr != nil {
			_ = primaryConn.Close()
			return nil, herr
		}
		var wireCH []byte
		var quicDCID [8]byte
		if c.mode == mimic.ModeQUIC {
			wireCH, quicDCID, _, herr = mimic.WrapQUICClientInitial(c.entry, c.cfg.SNI, chRaw)
			if herr != nil {
				_ = primaryConn.Close()
				return nil, herr
			}
		} else {
			wireCH = mimic.WrapObfsHandshake(c.mode, c.entry.ObfsAES, chRaw)
		}
		pending = append(pending, pendingAttempt{ch: chState, dcid: quicDCID})

		targetEP := endpoints[attempt%len(endpoints)]
		if _, err := primaryConn.WriteTo(wireCH, targetEP); err != nil {
			_ = primaryConn.Close()
			return nil, err
		}

		waitUntil := time.Now().Add(400 * time.Millisecond)
		if waitUntil.After(deadline) {
			waitUntil = deadline
		}
		for time.Now().Before(waitUntil) && sc == nil {
			_ = primaryConn.SetReadDeadline(waitUntil)
			n, raddr, rerr := primaryConn.ReadFrom(buf)
			if rerr != nil {
				if ctx.Err() != nil {
					_ = primaryConn.Close()
					return nil, ctx.Err()
				}
				break // waitUntil expired -> send next retry
			}
			// Try matching against every in-flight attempt (newest first)
			for i := len(pending) - 1; i >= 0; i-- {
				pa := pending[i]
				var shRaw []byte
				var uerr error
				if c.mode == mimic.ModeQUIC {
					shRaw, uerr = mimic.UnwrapQUICServerInitial(c.entry, pa.dcid[:], buf[:n])
				} else {
					shRaw, uerr = mimic.UnwrapObfsHandshake(c.mode, c.entry.ObfsAES, buf[:n])
				}
				if uerr != nil {
					continue
				}
				if cipher, _, ferr := pa.ch.Finish(shRaw); ferr == nil {
					sc = cipher
					if ua, ok := raddr.(*net.UDPAddr); ok {
						primary = ua
					}
					break
				}
			}
		}
	}
	if sc == nil {
		_ = primaryConn.Close()
		return nil, errors.New("skylarp: handshake timeout or authentication failed")
	}
	_ = primaryConn.SetReadDeadline(time.Time{})

	// 2. Build multipath manager: path 0 uses primaryConn; paths 1..N-1 open fresh ephemeral sockets
	pm := multipath.NewManager()
	p0 := pm.AddPath(0, primaryConn, primary)

	for i := 1; i < c.cfg.Paths; i++ {
		ep := endpoints[i%len(endpoints)]
		conn, err := c.openUDPSocket(ctx, ep.String())
		if err != nil {
			continue
		}
		pm.AddPath(uint8(i), conn, ep)
	}

	maxRateBps := float64(c.cfg.UpMbps) * 125_000 // Mbps -> bytes/sec
	sess := session.New(sc, pm, session.Options{
		IsClient:      true,
		Mode:          c.mode,
		ObfsAES:       c.entry.ObfsAES,
		FECEnabled:    c.cfg.FECEnabled,
		FECGenSize:    c.cfg.FECGen,
		FECMinRepairs: c.cfg.FECMin,
		FECTargetLoss: c.cfg.FECTarget,
		HARQEnabled:   c.cfg.HARQEnabled,
		EnablePQ:      c.cfg.PQEnabled,
		EnableCalib:   c.cfg.Calibrate,
		InitialMTU:    c.cfg.MTU,
		MaxRateBps:    maxRateBps,
		IdleTimeout:   c.cfg.IdleTimeout,
		LocalAddr:     primaryConn.LocalAddr(),
		RemoteAddr:    primary,
		OnClosed: func(_ [8]byte) {
			c.mu.Lock()
			if c.sess != nil && c.sess.ID() == sc.SessionID {
				c.sess = nil
			}
			c.mu.Unlock()
		},
	})

	// Launch per-path reader loops
	for _, p := range pm.AllPaths() {
		conn := p.Conn()
		if conn != nil {
			go c.readPathLoop(sess, p, conn)
		}
	}
	_ = p0
	c.sess = sess
	return sess, nil
}

func (c *Client) readPathLoop(sess *session.Session, p *multipath.Path, conn net.PacketConn) {
	buf := make([]byte, 2048)
	for {
		n, raddr, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt, uerr := mimic.UnwrapDataPacket(c.mode, c.entry.ObfsAES, buf[:n])
		if uerr != nil {
			continue
		}
		var udpAddr *net.UDPAddr
		if ua, ok := raddr.(*net.UDPAddr); ok {
			udpAddr = ua
		}
		_ = sess.HandlePacket(pkt, nil, udpAddr)
		if sess.IsClosed() {
			return
		}
	}
}

func (c *Client) openUDPSocket(ctx context.Context, serverAddr string) (net.PacketConn, error) {
	if c.cfg.ListenPacket != nil {
		return c.cfg.ListenPacket(ctx, serverAddr)
	}
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	setMaxUDPBuffers(conn)
	return conn, nil
}

// setMaxUDPBuffers negotiates the largest kernel UDP buffer accepted by the OS
// (e.g. 16 MiB on tuned Linux, ~6-7 MiB on macOS where kern.ipc.maxsockbuf=8 MiB rejects 16 MiB!).
func setMaxUDPBuffers(conn *net.UDPConn) {
	for _, sz := range []int{16 << 20, 8 << 20, 6 << 20, 4 << 20, 2 << 20, 1 << 20} {
		if conn.SetReadBuffer(sz) == nil {
			break
		}
	}
	for _, sz := range []int{16 << 20, 8 << 20, 6 << 20, 4 << 20, 2 << 20, 1 << 20} {
		if conn.SetWriteBuffer(sz) == nil {
			break
		}
	}
}

func (c *Client) resolveEndpoints() ([]*net.UDPAddr, error) {
	var eps []*net.UDPAddr
	primary, err := net.ResolveUDPAddr("udp", c.cfg.Server)
	if err != nil {
		return nil, err
	}
	eps = append(eps, primary)

	// Expand port ranges (e.g. "55100:55107") deterministically across paths so every server port is utilized!
	for _, pr := range c.cfg.ServerPorts {
		parts := strings.Split(pr, ":")
		if len(parts) == 2 {
			lo, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err1 == nil && err2 == nil && lo > 0 && hi >= lo && hi <= 65535 {
				span := hi - lo + 1
				for k := 0; k < c.cfg.Paths && k < span; k++ {
					p := lo + k
					if p == primary.Port {
						continue
					}
					eps = append(eps, &net.UDPAddr{IP: primary.IP, Port: p, Zone: primary.Zone})
				}
			}
		} else if p, err := strconv.Atoi(strings.TrimSpace(pr)); err == nil && p > 0 && p <= 65535 {
			eps = append(eps, &net.UDPAddr{IP: primary.IP, Port: p, Zone: primary.Zone})
		}
	}

	// Resolve optional extra endpoints (e.g. IPv6 or backup entry)
	for _, a := range c.cfg.Also {
		if ua, err := net.ResolveUDPAddr("udp", a); err == nil {
			eps = append(eps, ua)
		}
	}
	return eps, nil
}

type boundUDPConn struct {
	net.PacketConn
	target net.Addr
}

func (b *boundUDPConn) Read(p []byte) (int, error) {
	n, _, err := b.PacketConn.ReadFrom(p)
	return n, err
}

func (b *boundUDPConn) Write(p []byte) (int, error) {
	return b.PacketConn.WriteTo(p, b.target)
}

func (b *boundUDPConn) RemoteAddr() net.Addr { return b.target }
