package skylarp

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	scrypto "github.com/Lihaila/skylarp/internal/crypto"
	"github.com/Lihaila/skylarp/internal/fec"
	"github.com/Lihaila/skylarp/internal/frame"
	"github.com/Lihaila/skylarp/internal/mimic"
	"github.com/Lihaila/skylarp/internal/multipath"
	"github.com/Lihaila/skylarp/internal/session"
	"github.com/Lihaila/skylarp/internal/shaper"
	"github.com/Lihaila/skylarp/internal/stream"
)

type serverSessionEntry struct {
	sess *session.Session
	user *scrypto.UserEntry
	mode mimic.Mode
	conn *net.UDPConn
}

type serverUDPFlow struct {
	remoteConn *net.UDPConn
	assocID    uint32
	sess       *session.Session
	lastActive atomic.Int64
	closeOnce  sync.Once
}

func (f *serverUDPFlow) close() {
	f.closeOnce.Do(func() {
		_ = f.remoteConn.Close()
	})
}

// Server is a multi-user, active-probe-resistant skylarp UDP server supporting QUIC mimicry
// (with real HTTP/3 fallback relay), TLS/Plain obfuscation, multipath, adaptive FEC+HARQ, and paced streams.
type Server struct {
	cfg      ServerConfig
	registry *scrypto.UserRegistry
	seen     *scrypto.SeenKeyCache
	fallback *mimic.FallbackRelay

	conns    []*net.UDPConn
	mu       sync.RWMutex
	sessions map[[8]byte]*serverSessionEntry

	udpMu    sync.Mutex
	udpFlows map[string]*serverUDPFlow

	// Optional custom dial hooks (used when embedded as a sing-box Inbound)
	DialTCPFn func(ctx context.Context, addr frame.Addr) (net.Conn, error)

	closed    atomic.Bool
	closeOnce sync.Once
	doneCh    chan struct{}
}

func NewServer(cfg ServerConfig) (*Server, error) {
	users := make(map[string]string)
	for k, v := range cfg.Users {
		users[k] = v
	}
	if cfg.Password != "" {
		users[""] = cfg.Password
	}
	if len(users) == 0 {
		return nil, errors.New("skylarp: server requires Password or Users")
	}
	reg, err := scrypto.NewUserRegistry(users)
	if err != nil {
		return nil, err
	}
	if cfg.Listen == "" {
		cfg.Listen = ":55000"
	}
	if cfg.FECGen <= 0 {
		cfg.FECGen = fec.DefaultGenSize
	}
	if cfg.FECTarget <= 0 {
		cfg.FECTarget = 0.001
	}
	if cfg.MTU <= 0 {
		cfg.MTU = shaper.DefaultMTU
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 120 * time.Second
	}
	if cfg.FallbackAddr == "" {
		cfg.FallbackAddr = "www.bing.com:443"
	}

	return &Server{
		cfg:      cfg,
		registry: reg,
		seen:     scrypto.NewSeenKeyCache(5*time.Minute, 65536),
		sessions: make(map[[8]byte]*serverSessionEntry),
		udpFlows: make(map[string]*serverUDPFlow),
		doneCh:   make(chan struct{}),
	}, nil
}

// Start binds all configured UDP listen ports and starts serving.
func (s *Server) Start() error {
	addrs := append([]string{s.cfg.Listen}, s.cfg.ExtraListens...)
	for _, a := range addrs {
		uaddr, err := net.ResolveUDPAddr("udp", a)
		if err != nil {
			_ = s.Close()
			return err
		}
		conn, err := net.ListenUDP("udp", uaddr)
		if err != nil {
			_ = s.Close()
			return err
		}
		setMaxUDPBuffers(conn)
		s.conns = append(s.conns, conn)
	}

	primaryConn := s.conns[0]
	s.fallback = mimic.NewFallbackRelay(s.cfg.FallbackAddr, s.cfg.AllowSNIFallback, func(data []byte, addr *net.UDPAddr) {
		_, _ = primaryConn.WriteToUDP(data, addr)
	})

	for _, c := range s.conns {
		go s.serveConn(c)
	}
	go s.gcUDPFlows()
	return nil
}

// LocalAddr returns the primary bound UDP address (useful in tests with ":0").
func (s *Server) LocalAddr() net.Addr {
	if len(s.conns) == 0 {
		return nil
	}
	return s.conns[0].LocalAddr()
}

// ActiveSessions returns the number of currently active authenticated sessions.
func (s *Server) ActiveSessions() int {
	s.mu.RLock()
	n := len(s.sessions)
	s.mu.RUnlock()
	return n
}

// ReloadUsers hot-reloads the multi-user password table without interrupting active sessions.
func (s *Server) ReloadUsers(users map[string]string) error {
	return s.registry.Replace(users)
}

func (s *Server) serveConn(conn *net.UDPConn) {
	buf := make([]byte, 2048)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if s.closed.Load() {
				return
			}
			continue
		}
		s.handleDatagram(conn, raddr, buf[:n])
	}
}

func (s *Server) handleDatagram(conn *net.UDPConn, raddr *net.UDPAddr, pkt []byte) {
	// 1. Fast path: check if it's an active QUIC Short-Header session packet (DCID in bytes 1..8)
	if len(pkt) >= scrypto.EnvelopeOverhead && (pkt[0]&0xC0) == 0x40 {
		if sid, ok := scrypto.ExtractSessionID(pkt); ok {
			s.mu.RLock()
			entry := s.sessions[sid]
			s.mu.RUnlock()
			if entry != nil && entry.mode == mimic.ModeQUIC {
				_ = entry.sess.HandlePacket(pkt, conn, raddr)
				return
			}
		}
	}

	// 2. Check if it's a QUIC v1 Long Header (Initial handshake OR active prober!)
	if mimic.IsQUICLongHeader(pkt) {
		chRaw, user, dcid, scid, sni, err := mimic.UnwrapQUICClientInitial(s.registry, pkt)
		if err == nil && user != nil {
			s.acceptHandshake(conn, raddr, chRaw, mimic.ModeQUIC, dcid, scid)
			return
		}
		// Active probe or stranger QUIC traffic -> transparently relay to real HTTP/3 fallback site!
		if s.fallback != nil {
			cp := make([]byte, len(pkt))
			copy(cp, pkt)
			s.fallback.Forward(raddr, sni, cp)
		}
		return
	}

	// 3. Check TLS-obfs or Plain-obfs active session packets & handshakes across registered users
	users := s.registry.Snapshot()
	isTLSRec := len(pkt) >= 5 && pkt[0] == 0x17 && pkt[1] == 0x03 && pkt[2] == 0x03

	for _, u := range users {
		// Try data packet unwrap first
		mode := mimic.ModePlain
		if isTLSRec {
			mode = mimic.ModeTLS
		}
		// Make copy so failed unwrap doesn't corrupt pkt for next user
		cand := make([]byte, len(pkt))
		copy(cand, pkt)
		if unwrapped, err := mimic.UnwrapDataPacket(mode, u.ObfsAES, cand); err == nil {
			if sid, ok := scrypto.ExtractSessionID(unwrapped); ok {
				s.mu.RLock()
				entry := s.sessions[sid]
				s.mu.RUnlock()
				if entry != nil && entry.mode == mode {
					_ = entry.sess.HandlePacket(unwrapped, conn, raddr)
					return
				}
			}
		}

		// Try handshake unwrap
		if chRaw, err := mimic.UnwrapObfsHandshake(mode, u.ObfsAES, pkt); err == nil && len(chRaw) == scrypto.ClientHelloSize {
			s.acceptHandshake(conn, raddr, chRaw, mode, nil, nil)
			return
		}
	}

	// 4. Unauthenticated non-QUIC garbage -> return ZERO bytes (active-probe silent drop!)
}

func (s *Server) acceptHandshake(conn *net.UDPConn, raddr *net.UDPAddr, chRaw []byte, mode mimic.Mode, dcid, scid []byte) {
	var serverFlags uint32 = scrypto.FlagStreams | scrypto.FlagPQ
	if s.cfg.FECEnabled {
		serverFlags |= scrypto.FlagFEC
	}
	if s.cfg.HARQEnabled {
		serverFlags |= scrypto.FlagHARQ
	}

	res, err := scrypto.AcceptClientHello(s.registry, s.seen, chRaw, serverFlags, time.Now())
	if err != nil {
		// Stale / replayed / invalid -> zero bytes returned!
		return
	}

	var replyWire []byte
	if mode == mimic.ModeQUIC {
		replyWire, err = mimic.WrapQUICServerInitial(res.User, dcid, scid, res.ServerHello)
		if err != nil {
			return
		}
	} else {
		replyWire = mimic.WrapObfsHandshake(mode, res.User.ObfsAES, res.ServerHello)
	}

	pm := multipath.NewManager()
	pm.AddPath(0, conn, raddr)

	maxRateBps := float64(s.cfg.DownMbps) * 125_000
	sess := session.New(res.Cipher, pm, session.Options{
		IsClient:      false,
		Mode:          mode,
		ObfsAES:       res.User.ObfsAES,
		FECEnabled:    s.cfg.FECEnabled && (res.ClientFlags&scrypto.FlagFEC) != 0,
		FECGenSize:    s.cfg.FECGen,
		FECMinRepairs: s.cfg.FECMin,
		FECTargetLoss: s.cfg.FECTarget,
		HARQEnabled:   s.cfg.HARQEnabled && (res.ClientFlags&scrypto.FlagHARQ) != 0,
		EnablePQ:      true,
		EnableCalib:   true,
		InitialMTU:    s.cfg.MTU,
		MaxRateBps:    maxRateBps,
		IdleTimeout:   s.cfg.IdleTimeout,
		LocalAddr:     conn.LocalAddr(),
		RemoteAddr:    raddr,
		OnIncomingSYN: s.handleIncomingStream,
		OnIncomingUDP: s.handleIncomingUDP,
		OnClosed: func(sid [8]byte) {
			s.mu.Lock()
			delete(s.sessions, sid)
			s.mu.Unlock()
		},
	})

	s.mu.Lock()
	s.sessions[res.SessionID] = &serverSessionEntry{
		sess: sess,
		user: res.User,
		mode: mode,
		conn: conn,
	}
	s.mu.Unlock()

	_, _ = conn.WriteToUDP(replyWire, raddr)
}

func (s *Server) handleIncomingStream(sess *session.Session, st *stream.Stream, addr frame.Addr) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var targetConn net.Conn
	var err error
	if s.DialTCPFn != nil {
		targetConn, err = s.DialTCPFn(ctx, addr)
	} else {
		var d net.Dialer
		targetConn, err = d.DialContext(ctx, "tcp", net.JoinHostPort(addr.Host, strconv.Itoa(int(addr.Port))))
	}
	if err != nil {
		return err
	}

	go func() {
		defer targetConn.Close()
		defer st.Close()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			buf := make([]byte, 256*1024)
			_, _ = io.CopyBuffer(targetConn, st, buf)
			if tc, ok := targetConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		go func() {
			defer wg.Done()
			buf := make([]byte, 256*1024)
			_, _ = io.CopyBuffer(st, targetConn, buf)
			_ = st.CloseWrite()
		}()
		wg.Wait()
	}()
	return nil
}

func (s *Server) handleIncomingUDP(sess *session.Session, assocID uint32, addr frame.Addr, data []byte) {
	target := net.JoinHostPort(addr.Host, strconv.Itoa(int(addr.Port)))
	sid := sess.ID()
	key := string(sid[:]) + ":" + strconv.FormatUint(uint64(assocID), 10) + ":" + target

	s.udpMu.Lock()
	flow := s.udpFlows[key]
	s.udpMu.Unlock()

	if flow == nil {
		raddr, err := net.ResolveUDPAddr("udp", target)
		if err != nil {
			return
		}
		uconn, err := net.DialUDP("udp", nil, raddr)
		if err != nil {
			return
		}
		flow = &serverUDPFlow{
			remoteConn: uconn,
			assocID:    assocID,
			sess:       sess,
		}
		flow.lastActive.Store(time.Now().UnixNano())

		s.udpMu.Lock()
		if existing := s.udpFlows[key]; existing != nil {
			s.udpMu.Unlock()
			flow.close()
			flow = existing
		} else {
			s.udpFlows[key] = flow
			s.udpMu.Unlock()
			go func() {
				defer func() {
					flow.close()
					s.udpMu.Lock()
					if s.udpFlows[key] == flow {
						delete(s.udpFlows, key)
					}
					s.udpMu.Unlock()
				}()
				buf := make([]byte, 2048)
				for {
					_ = uconn.SetReadDeadline(time.Now().Add(60 * time.Second))
					n, err := uconn.Read(buf)
					if err != nil {
						return
					}
					flow.lastActive.Store(time.Now().UnixNano())
					if err := sess.SendUDP(assocID, addr, buf[:n]); err != nil {
						return
					}
				}
			}()
		}
	}

	flow.lastActive.Store(time.Now().UnixNano())
	_, _ = flow.remoteConn.Write(data)
}

func (s *Server) gcUDPFlows() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.doneCh:
			return
		case <-ticker.C:
			now := time.Now().UnixNano()
			s.udpMu.Lock()
			for k, f := range s.udpFlows {
				if now-f.lastActive.Load() > (90 * time.Second).Nanoseconds() {
					f.close()
					delete(s.udpFlows, k)
				}
			}
			s.udpMu.Unlock()
		}
	}
}

func (s *Server) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.doneCh)
		if s.fallback != nil {
			s.fallback.Close()
		}
		for _, c := range s.conns {
			_ = c.Close()
		}
		s.mu.Lock()
		entries := make([]*serverSessionEntry, 0, len(s.sessions))
		for _, e := range s.sessions {
			entries = append(entries, e)
		}
		s.sessions = make(map[[8]byte]*serverSessionEntry)
		s.mu.Unlock()
		for _, e := range entries {
			_ = e.sess.Close()
		}
		s.udpMu.Lock()
		for _, f := range s.udpFlows {
			f.close()
		}
		s.udpFlows = make(map[string]*serverUDPFlow)
		s.udpMu.Unlock()
	})
	return nil
}
