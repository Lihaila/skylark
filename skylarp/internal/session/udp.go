package session

import (
	"errors"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lihaila/skylarp/internal/frame"
	"github.com/Lihaila/skylarp/internal/profile"
)

type udpDatagram struct {
	addr frame.Addr
	data []byte
}

// UDPConn implements net.PacketConn over a skylarp Session (protected by adaptive FEC + HARQ).
type UDPConn struct {
	sess    *Session
	assocID uint32

	inbox        chan udpDatagram
	readDeadline atomic.Value // time.Time
	closed       atomic.Bool
	closeOnce    sync.Once
	doneCh       chan struct{}
}

// OpenUDP creates a new multiplexed UDP association on this session.
func (s *Session) OpenUDP() (*UDPConn, error) {
	if s.closed.Load() {
		return nil, ErrSessionClosed
	}
	aid := s.nextAssoc.Add(1)
	qSize := 256
	if profile.LowMemory {
		qSize = 64
	}
	u := &UDPConn{
		sess:    s,
		assocID: aid,
		inbox:   make(chan udpDatagram, qSize),
		doneCh:  make(chan struct{}),
	}
	s.udpMu.Lock()
	s.udpAssocs[aid] = u
	s.udpMu.Unlock()
	return u, nil
}

func (u *UDPConn) deliver(addr frame.Addr, data []byte) {
	if u.closed.Load() {
		return
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	select {
	case u.inbox <- udpDatagram{addr: addr, data: cp}:
	default:
		// Drop oldest/newest when consumer is stalled to keep bounded memory
	}
}

func (u *UDPConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var timer *time.Timer
	var timerCh <-chan time.Time
	if v := u.readDeadline.Load(); v != nil {
		if dl := v.(time.Time); !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: errors.New("i/o timeout")}
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}
	}
	if timer != nil {
		defer timer.Stop()
	}

	select {
	case dg := <-u.inbox:
		n := copy(p, dg.data)
		return n, udpAddrFromFrame(dg.addr), nil
	case <-u.doneCh:
		return 0, nil, net.ErrClosed
	case <-timerCh:
		return 0, nil, &net.OpError{Op: "read", Net: "udp", Err: errors.New("i/o timeout")}
	}
}

func (u *UDPConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if u.closed.Load() {
		return 0, net.ErrClosed
	}
	fa, err := frameAddrFromNet(addr)
	if err != nil {
		return 0, err
	}
	if err := u.sess.SendUDP(u.assocID, fa, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (u *UDPConn) Close() error {
	u.closeOnce.Do(func() {
		u.closed.Store(true)
		close(u.doneCh)
		u.sess.udpMu.Lock()
		delete(u.sess.udpAssocs, u.assocID)
		u.sess.udpMu.Unlock()
	})
	return nil
}

func (u *UDPConn) LocalAddr() net.Addr {
	if u.sess.opts.LocalAddr != nil {
		return u.sess.opts.LocalAddr
	}
	return &net.UDPAddr{IP: net.IPv4zero, Port: 0}
}

func (u *UDPConn) SetDeadline(t time.Time) error {
	return u.SetReadDeadline(t)
}

func (u *UDPConn) SetReadDeadline(t time.Time) error {
	u.readDeadline.Store(t)
	return nil
}

func (u *UDPConn) SetWriteDeadline(t time.Time) error {
	return nil
}

// FrameAddr implements net.Addr while preserving domain names without forcing local DNS resolution.
type FrameAddr struct {
	Addr frame.Addr
}

func (a FrameAddr) Network() string { return "udp" }
func (a FrameAddr) String() string {
	return net.JoinHostPort(a.Addr.Host, strconv.Itoa(int(a.Addr.Port)))
}

func udpAddrFromFrame(fa frame.Addr) net.Addr {
	if ip := net.ParseIP(fa.Host); ip != nil {
		return &net.UDPAddr{IP: ip, Port: int(fa.Port)}
	}
	return FrameAddr{Addr: fa}
}

func frameAddrFromNet(addr net.Addr) (frame.Addr, error) {
	if fa, ok := addr.(FrameAddr); ok {
		return fa.Addr, nil
	}
	if ua, ok := addr.(*net.UDPAddr); ok {
		return frame.Addr{Host: ua.IP.String(), Port: uint16(ua.Port)}, nil
	}
	host, portStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		return frame.Addr{}, err
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 0 || p > 65535 {
		return frame.Addr{}, frame.ErrInvalidAddr
	}
	return frame.Addr{Host: host, Port: uint16(p)}, nil
}
