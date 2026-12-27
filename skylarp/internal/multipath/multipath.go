package multipath

import (
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lihaila/skylarp/internal/frame"
)

const (
	MaxPaths           = 16
	defaultInitialRTT  = 80 * time.Millisecond
	pathDeadTimeout    = 20 * time.Second
	minRTTWindow       = 10 * time.Second
)

// Path represents one UDP transport path within a single logical skylarp session.
type Path struct {
	ID         uint8
	mu         sync.RWMutex
	remoteAddr *net.UDPAddr
	conn       net.PacketConn // non-nil on client side

	// RTT telemetry (RFC 6298)
	srtt      time.Duration
	rttVar    time.Duration
	minRTT    time.Duration
	minRTTAt  time.Time
	hasRTT    bool

	// Loss telemetry (sender-side view reported by peer, 0.0..1.0)
	txLossRate float64
	// Receiver-side loss tracking for reporting back to peer
	rxTotal    uint32
	rxLost     uint32
	rxMaxSeq   uint64
	rxSeenInit bool

	txPkts     atomic.Uint64
	txBytes    atomic.Uint64
	rxPkts     atomic.Uint64
	rxBytes    atomic.Uint64
	lastRxNano atomic.Int64
	lastTxNano atomic.Int64
}

func newPath(id uint8, conn net.PacketConn, remote *net.UDPAddr) *Path {
	p := &Path{
		ID:         id,
		conn:       conn,
		remoteAddr: remote,
		srtt:       defaultInitialRTT,
		rttVar:     defaultInitialRTT / 2,
		minRTT:     defaultInitialRTT,
		minRTTAt:   time.Now(),
	}
	p.lastRxNano.Store(time.Now().UnixNano())
	return p
}

func (p *Path) RemoteAddr() *net.UDPAddr {
	p.mu.RLock()
	a := p.remoteAddr
	p.mu.RUnlock()
	return a
}

func (p *Path) SetRemoteAddr(addr *net.UDPAddr) {
	p.mu.Lock()
	p.remoteAddr = addr
	p.mu.Unlock()
}

func (p *Path) Conn() net.PacketConn {
	p.mu.RLock()
	c := p.conn
	p.mu.RUnlock()
	return c
}

func (p *Path) SetConn(conn net.PacketConn) {
	p.mu.Lock()
	old := p.conn
	p.conn = conn
	p.mu.Unlock()
	if old != nil && old != conn {
		_ = old.Close()
	}
}

func (p *Path) UpdateRTT(sample time.Duration, now time.Time) {
	if sample <= 0 || sample > 10*time.Second {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.hasRTT {
		p.hasRTT = true
		p.srtt = sample
		p.rttVar = sample / 2
		p.minRTT = sample
		p.minRTTAt = now
		return
	}
	diff := p.srtt - sample
	if diff < 0 {
		diff = -diff
	}
	p.rttVar = (3*p.rttVar + diff) / 4
	p.srtt = (7*p.srtt + sample) / 8
	if sample < p.minRTT || now.Sub(p.minRTTAt) > minRTTWindow {
		p.minRTT = sample
		p.minRTTAt = now
	}
}

func (p *Path) UpdatePeerLoss(lossQ16 uint16) {
	sample := float64(lossQ16) / 65535.0
	p.mu.Lock()
	if p.txLossRate == 0 {
		p.txLossRate = sample
	} else {
		p.txLossRate = 0.5*p.txLossRate + 0.5*sample
	}
	p.mu.Unlock()
}

func (p *Path) RecordRx(bytes int, now time.Time) {
	p.rxPkts.Add(1)
	p.rxBytes.Add(uint64(bytes))
	p.lastRxNano.Store(now.UnixNano())
}

func (p *Path) RecordTx(bytes int, now time.Time) {
	p.txPkts.Add(1)
	p.txBytes.Add(uint64(bytes))
	p.lastTxNano.Store(now.UnixNano())
}

func (p *Path) Metrics() (srtt, rttVar, minRTT time.Duration, loss float64, alive bool) {
	p.mu.RLock()
	srtt = p.srtt
	rttVar = p.rttVar
	minRTT = p.minRTT
	loss = p.txLossRate
	p.mu.RUnlock()
	lastRx := time.Unix(0, p.lastRxNano.Load())
	alive = time.Since(lastRx) < pathDeadTimeout
	return
}

// bulkTable is an immutable 64-slot lock-free weighted path table rebuilt periodically.
type bulkTable struct {
	slots [64]*Path
}

// aggSnapshot is an immutable lock-free cache of AggregateTelemetry updated periodically.
type aggSnapshot struct {
	minRTT  time.Duration
	srtt    time.Duration
	rttVar  time.Duration
	avgLoss float64
}

// Manager manages all UDP paths of a single session and performs adaptive scheduling.
type Manager struct {
	mu    sync.RWMutex
	paths []*Path
	byID  [MaxPaths]*Path

	// Lock-free hot-path scheduler & telemetry cache (eliminates per-packet time.Now/mutex overhead!)
	table atomic.Pointer[bulkTable]
	agg   atomic.Pointer[aggSnapshot]

	// Session-level RX packet loss tracker using a 2048-packet reorder-tolerant bitmap
	rxMu        sync.Mutex
	rxInit      bool
	rxMaxSeq    uint64
	rxBitmap    [32]uint64 // covers [rxMaxSeq-2047 .. rxMaxSeq] (~60ms reorder window at 50 MB/s!)
	rxEvaluated uint64
	rxLostEval  uint64
	rxLossEWMA  float64

	rrCounter atomic.Uint64
}

func NewManager() *Manager {
	m := &Manager{}
	m.agg.Store(&aggSnapshot{
		minRTT: defaultInitialRTT,
		srtt:   defaultInitialRTT,
		rttVar: defaultInitialRTT / 2,
	})
	return m
}

// AddPath registers or updates a path by ID.
func (m *Manager) AddPath(id uint8, conn net.PacketConn, remote *net.UDPAddr) *Path {
	if int(id) >= MaxPaths {
		id = id % MaxPaths
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if existing := m.byID[id]; existing != nil {
		if remote != nil {
			existing.SetRemoteAddr(remote)
		}
		if conn != nil {
			existing.SetConn(conn)
		}
		return existing
	}
	p := newPath(id, conn, remote)
	m.byID[id] = p
	m.paths = append(m.paths, p)
	m.rebuildTableLocked()
	return p
}

// RefreshScheduler rebuilds the lock-free weighted PickBulk table and refreshes cached telemetry.
func (m *Manager) RefreshScheduler() {
	m.mu.RLock()
	m.rebuildTableLocked()
	m.refreshAggLocked()
	m.mu.RUnlock()
}

func (m *Manager) refreshAggLocked() {
	if len(m.paths) == 0 {
		return
	}
	minRTT := time.Hour
	var sumSRTT, sumVar time.Duration
	var sumLoss float64
	aliveCnt := 0
	for _, p := range m.paths {
		s, v, mr, l, alive := p.Metrics()
		if !alive {
			continue
		}
		aliveCnt++
		if mr < minRTT {
			minRTT = mr
		}
		sumSRTT += s
		sumVar += v
		sumLoss += l
	}
	if aliveCnt == 0 {
		s, v, mr, l, _ := m.paths[0].Metrics()
		m.agg.Store(&aggSnapshot{minRTT: mr, srtt: s, rttVar: v, avgLoss: l})
		return
	}
	m.agg.Store(&aggSnapshot{
		minRTT:  minRTT,
		srtt:    sumSRTT / time.Duration(aliveCnt),
		rttVar:  sumVar / time.Duration(aliveCnt),
		avgLoss: sumLoss / float64(aliveCnt),
	})
}

func (m *Manager) rebuildTableLocked() {
	n := len(m.paths)
	if n == 0 {
		m.table.Store(nil)
		return
	}
	var scores [MaxPaths]float64
	var total float64
	for i, p := range m.paths {
		srtt, _, _, loss, alive := p.Metrics()
		if !alive {
			scores[i] = 0.02
		} else {
			surv := 1.0 - loss
			if surv < 0.05 {
				surv = 0.05
			}
			rttMs := float64(srtt.Milliseconds())
			if rttMs < 5 {
				rttMs = 5
			}
			sc := (surv * surv * surv) / (rttMs / 50.0)
			if sc < 0.05 {
				sc = 0.05
			}
			scores[i] = sc
		}
		total += scores[i]
	}
	tbl := &bulkTable{}
	// Interleave slots cleanly using smooth weighted round-robin so consecutive packets
	// stripe evenly across ALL healthy paths (maximizes multi-path aggregation & avoids bursts!).
	var cur [MaxPaths]float64
	for slot := 0; slot < 64; slot++ {
		bestIdx := 0
		bestVal := -1e9
		for i := 0; i < n; i++ {
			cur[i] += scores[i]
			if cur[i] > bestVal {
				bestVal = cur[i]
				bestIdx = i
			}
		}
		cur[bestIdx] -= total
		tbl.slots[slot] = m.paths[bestIdx]
	}
	m.table.Store(tbl)
}

// GetPath returns the path with the given ID, or nil.
func (m *Manager) GetPath(id uint8) *Path {
	if int(id) >= MaxPaths {
		return nil
	}
	m.mu.RLock()
	p := m.byID[id]
	m.mu.RUnlock()
	return p
}

// AllPaths returns a snapshot slice of all registered paths.
func (m *Manager) AllPaths() []*Path {
	m.mu.RLock()
	out := make([]*Path, len(m.paths))
	copy(out, m.paths)
	m.mu.RUnlock()
	return out
}

// RecordSessionRx updates the receiver's observed packet loss estimator from monotonic session seqs.
func (m *Manager) RecordSessionRx(pathID uint8, seq uint64, bytes int, conn net.PacketConn, remote *net.UDPAddr, now time.Time) *Path {
	p := m.GetPath(pathID)
	if p == nil && remote != nil {
		p = m.AddPath(pathID, conn, remote)
	}
	if p != nil {
		if remote != nil {
			p.SetRemoteAddr(remote)
		}
		if conn != nil && p.Conn() != conn {
			p.mu.Lock()
			p.conn = conn
			p.mu.Unlock()
		}
		p.RecordRx(bytes, now)
	}

	const rxWin = 2048
	const rxWords = 32
	m.rxMu.Lock()
	if !m.rxInit {
		m.rxInit = true
		m.rxMaxSeq = seq
		m.rxBitmap[(seq/64)%rxWords] = uint64(1) << (seq % 64)
	} else if seq > m.rxMaxSeq {
		advance := seq - m.rxMaxSeq
		if advance > rxWin {
			advance = rxWin
		}
		for step := uint64(1); step <= advance; step++ {
			cur := m.rxMaxSeq + step
			if cur >= rxWin {
				oldSeq := cur - rxWin
				w := (oldSeq / 64) % rxWords
				bit := uint64(1) << (oldSeq % 64)
				m.rxEvaluated++
				if (m.rxBitmap[w] & bit) == 0 {
					m.rxLostEval++
				}
				m.rxBitmap[w] &^= bit
			}
		}
		m.rxMaxSeq = seq
		m.rxBitmap[(seq/64)%rxWords] |= uint64(1) << (seq % 64)
		if m.rxEvaluated >= 256 {
			sample := float64(m.rxLostEval) / float64(m.rxEvaluated)
			if m.rxLossEWMA == 0 {
				m.rxLossEWMA = sample
			} else {
				m.rxLossEWMA = 0.70*m.rxLossEWMA + 0.30*sample
			}
			m.rxEvaluated = 0
			m.rxLostEval = 0
		}
	} else if m.rxMaxSeq-seq < rxWin {
		m.rxBitmap[(seq/64)%rxWords] |= uint64(1) << (seq % 64)
	}
	m.rxMu.Unlock()
	return p
}

// RxLossQ16 returns our current measured inbound loss rate scaled to [0, 65535] for peer feedback.
// Uses the 2048-packet reorder-immune EWMA once warm, or an exact early-window scan during the
// first 2048 packets so short/new sessions lock onto true link loss within ~100 packets!
func (m *Manager) RxLossQ16() uint16 {
	m.rxMu.Lock()
	loss := m.rxLossEWMA
	if loss == 0 && m.rxEvaluated >= 64 {
		loss = float64(m.rxLostEval) / float64(m.rxEvaluated)
	}
	if loss == 0 && m.rxInit && m.rxMaxSeq >= 96 && m.rxMaxSeq < 2048 {
		// Exact early-session loss scan on [1 .. rxMaxSeq-64] (leaves 64-pkt reorder margin)
		end := m.rxMaxSeq - 64
		var tot, lost uint64
		for s := uint64(1); s <= end; s++ {
			tot++
			if (m.rxBitmap[(s/64)%32] & (uint64(1) << (s % 64))) == 0 {
				lost++
			}
		}
		if tot > 0 {
			loss = float64(lost) / float64(tot)
		}
	}
	m.rxMu.Unlock()
	if loss < 0 {
		loss = 0
	}
	if loss > 1 {
		loss = 1
	}
	return uint16(math.Round(loss * 65535.0))
}

// BuildPathStats builds a compact PathStats report for peer feedback.
func (m *Manager) BuildPathStats() []frame.PathStatEntry {
	paths := m.AllPaths()
	lossQ16 := m.RxLossQ16()
	out := make([]frame.PathStatEntry, 0, len(paths))
	for _, p := range paths {
		out = append(out, frame.PathStatEntry{
			PathID:  p.ID,
			RxPkts:  uint32(p.rxPkts.Load()),
			LossQ16: lossQ16,
		})
	}
	return out
}

// PickBulk selects the next path in O(1) lock-free using contiguous 32-packet bursts per path.
// Burst striping preserves multi-path bandwidth aggregation while maximizing Linux sendmmsg batching!
func (m *Manager) PickBulk() *Path {
	if tbl := m.table.Load(); tbl != nil {
		idx := (m.rrCounter.Add(1) >> 5) & 63
		return tbl.slots[idx]
	}
	m.mu.RLock()
	var p *Path
	if len(m.paths) > 0 {
		p = m.paths[0]
	}
	m.mu.RUnlock()
	return p
}

// PickControl returns the best 1 path (or top 2 paths if loss > 3%) for latency-critical control frames.
func (m *Manager) PickControl() []*Path {
	m.mu.RLock()
	paths := m.paths
	m.mu.RUnlock()

	if len(paths) == 0 {
		return nil
	}
	if len(paths) == 1 {
		return []*Path{paths[0]}
	}

	var first, second *Path
	bestCost := math.MaxFloat64
	secondCost := math.MaxFloat64
	bestLoss := 0.0

	for _, p := range paths {
		srtt, _, _, loss, alive := p.Metrics()
		cost := float64(srtt.Milliseconds()) * (1.0 + 6.0*loss)
		if !alive {
			cost += 10000
		}
		if cost < bestCost {
			second = first
			secondCost = bestCost
			first = p
			bestCost = cost
			bestLoss = loss
		} else if cost < secondCost {
			second = p
			secondCost = cost
		}
	}
	if bestLoss > 0.03 && second != nil {
		return []*Path{first, second}
	}
	return []*Path{first}
}

// AggregateTelemetry returns cached (minRTT, srtt, rttVar, avgLoss) in O(1) lock-free (zero syscalls!).
func (m *Manager) AggregateTelemetry() (minRTT, srtt, rttVar time.Duration, avgLoss float64) {
	if snap := m.agg.Load(); snap != nil {
		return snap.minRTT, snap.srtt, snap.rttVar, snap.avgLoss
	}
	return defaultInitialRTT, defaultInitialRTT, defaultInitialRTT / 2, 0
}

// CloseAll closes all client-owned UDP sockets.
func (m *Manager) CloseAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.paths {
		if c := p.Conn(); c != nil {
			_ = c.Close()
		}
	}
}
