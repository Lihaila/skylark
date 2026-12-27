package mimic

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxFallbackFlows     = 1024
	fallbackIdleTimeout  = 30 * time.Second
	amplificationFactor  = 3
)

type fallbackFlow struct {
	upstream   *net.UDPConn
	clientAddr *net.UDPAddr
	bytesIn    atomic.Int64
	bytesOut   atomic.Int64
	pktsIn     atomic.Int64
	lastActive atomic.Int64 // unix nanos
	closeOnce  sync.Once
}

func (f *fallbackFlow) close() {
	f.closeOnce.Do(func() {
		_ = f.upstream.Close()
	})
}

// FallbackRelay transparently proxies unauthenticated QUIC/UDP packets (e.g. active probers)
// to a real upstream HTTP/3 site while enforcing RFC 9000 3x anti-amplification and SSRF blocks.
type FallbackRelay struct {
	defaultTarget string
	allowSNI      bool
	replyFn       func(data []byte, addr *net.UDPAddr)

	mu     sync.Mutex
	flows  map[string]*fallbackFlow
	closed bool
}

// NewFallbackRelay creates an active-probe fallback relay.
func NewFallbackRelay(defaultTarget string, allowSNI bool, replyFn func(data []byte, addr *net.UDPAddr)) *FallbackRelay {
	if defaultTarget == "" {
		defaultTarget = "www.bing.com:443"
	}
	r := &FallbackRelay{
		defaultTarget: defaultTarget,
		allowSNI:      allowSNI,
		replyFn:       replyFn,
		flows:         make(map[string]*fallbackFlow),
	}
	go r.gcLoop()
	return r
}

// Forward relays a stranger's UDP packet to the upstream fallback site.
func (r *FallbackRelay) Forward(clientAddr *net.UDPAddr, sni string, pkt []byte) {
	if len(pkt) == 0 || clientAddr == nil {
		return
	}
	key := clientAddr.String()

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	f, ok := r.flows[key]
	if !ok {
		if len(r.flows) >= maxFallbackFlows {
			r.mu.Unlock()
			return
		}
		target := r.defaultTarget
		if r.allowSNI && isSafeSNIHost(sni) {
			target = net.JoinHostPort(sni, "443")
		}
		r.mu.Unlock()

		// Resolve & validate target outside lock (block SSRF to private/loopback IPs!)
		raddr, err := resolvePublicUDPAddr(target)
		if err != nil {
			raddr, err = resolvePublicUDPAddr(r.defaultTarget)
			if err != nil {
				return
			}
		}
		up, err := net.DialUDP("udp", nil, raddr)
		if err != nil {
			return
		}

		f = &fallbackFlow{
			upstream:   up,
			clientAddr: clientAddr,
		}
		f.lastActive.Store(time.Now().UnixNano())

		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			f.close()
			return
		}
		if existing, exists := r.flows[key]; exists {
			r.mu.Unlock()
			f.close()
			f = existing
		} else {
			r.flows[key] = f
			r.mu.Unlock()
			go r.readLoop(key, f)
		}
	} else {
		r.mu.Unlock()
	}

	f.bytesIn.Add(int64(len(pkt)))
	f.pktsIn.Add(1)
	f.lastActive.Store(time.Now().UnixNano())
	_, _ = f.upstream.Write(pkt)
}

func (r *FallbackRelay) readLoop(key string, f *fallbackFlow) {
	defer func() {
		f.close()
		r.mu.Lock()
		if r.flows[key] == f {
			delete(r.flows, key)
		}
		r.mu.Unlock()
	}()

	buf := make([]byte, 2048)
	for {
		_ = f.upstream.SetReadDeadline(time.Now().Add(fallbackIdleTimeout))
		n, err := f.upstream.Read(buf)
		if err != nil {
			return
		}
		// Enforce RFC 9000 3x anti-amplification until client sends >= 2 packets
		if f.pktsIn.Load() < 2 {
			budget := f.bytesIn.Load() * amplificationFactor
			if f.bytesOut.Load()+int64(n) > budget {
				continue
			}
		}
		f.bytesOut.Add(int64(n))
		f.lastActive.Store(time.Now().UnixNano())
		if r.replyFn != nil {
			r.replyFn(buf[:n], f.clientAddr)
		}
	}
}

func (r *FallbackRelay) gcLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now().UnixNano()
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			return
		}
		for k, f := range r.flows {
			if now-f.lastActive.Load() > fallbackIdleTimeout.Nanoseconds() {
				f.close()
				delete(r.flows, k)
			}
		}
		r.mu.Unlock()
	}
}

func (r *FallbackRelay) Close() {
	r.mu.Lock()
	r.closed = true
	for k, f := range r.flows {
		f.close()
		delete(r.flows, k)
	}
	r.mu.Unlock()
}

func isSafeSNIHost(sni string) bool {
	if len(sni) == 0 || len(sni) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(sni); err == nil {
		return false // disallow raw IP literals in SNI
	}
	for i := 0; i < len(sni); i++ {
		c := sni[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
			return false
		}
	}
	return true
}

func resolvePublicUDPAddr(hostport string) (*net.UDPAddr, error) {
	addr, err := net.ResolveUDPAddr("udp", hostport)
	if err != nil {
		return nil, err
	}
	ip, ok := netip.AddrFromSlice(addr.IP)
	if !ok {
		return nil, net.InvalidAddrError("invalid ip")
	}
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return nil, net.InvalidAddrError("private fallback target rejected")
	}
	return addr, nil
}
