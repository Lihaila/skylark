package stream

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lihaila/skylarp/internal/frame"
	"github.com/Lihaila/skylarp/internal/profile"
)

const (
	MaxSegmentPayload = 1350 // fits cleanly under 1440 PMTU even with +7B FECData / +13B FECRepair header!
	minRTO            = 350 * time.Millisecond
	maxRTO            = 2500 * time.Millisecond
	sackDelay         = 25 * time.Millisecond // flow-control window update cadence (packet ACKs use 5ms FrameAck!)
	sackEveryPkts     = 64
)

var (
	ErrStreamClosed = errors.New("skylarp: stream closed")
	ErrStreamReset  = errors.New("skylarp: stream reset by peer")
	ErrTimeout      = timeoutError{}
)

type timeoutError struct{}

func (timeoutError) Error() string   { return "skylarp: i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// TransportCallbacks connects a Stream to its parent Session for sending frames & reading RTT/loss.
type TransportCallbacks struct {
	SendData   func(streamID uint32, offset uint64, fin bool, data []byte, redundant bool)
	SendSACK   func(streamID uint32, cumAck uint64, window uint32, ranges []frame.SACKRange)
	SendRST    func(streamID uint32, code uint16)
	GetRTTLoss func() (srtt, rttVar time.Duration, loss float64)
	ReportRTT  func(sample time.Duration)
	OnClosed   func(streamID uint32)
	LocalAddr  net.Addr
	RemoteAddr net.Addr
}

type sendSeg struct {
	offset    uint64
	data      []byte
	buf       [MaxSegmentPayload]byte // inline buffer pooled via segPool (zero per-packet heap alloc!)
	fin       bool
	firstSent time.Time
	lastSent  time.Time
	retrans   int
	dupSacks  int
	acked     bool
	refs      atomic.Int32
}

var segPool = sync.Pool{
	New: func() any { return new(sendSeg) },
}

func acquireSeg() *sendSeg {
	seg := segPool.Get().(*sendSeg)
	seg.retrans = 0
	seg.dupSacks = 0
	seg.acked = false
	seg.fin = false
	seg.data = nil
	seg.refs.Store(1) // owned by unacked slice
	return seg
}

func (seg *sendSeg) release() {
	if seg.refs.Add(-1) == 0 {
		seg.data = nil
		segPool.Put(seg)
	}
}

// Stream implements a full-duplex, loss-tolerant, BBR-paced reliable net.Conn over skylarp UDP.
type Stream struct {
	ID    uint32
	cb    TransportCallbacks
	pacer *Pacer

	maxRecvWin     uint32
	globalSem      *atomic.Int64 // optional shared connection receive window budget
	sessionFlight  *atomic.Int64 // optional shared session-wide in-flight bytes counter

	// Send side
	sendMu        sync.Mutex
	sendNextOff   uint64
	sendUna       uint64 // lowest unacked offset
	peerWindow    uint32
	inFlightBytes int64
	unacked       []*sendSeg          // ordered by offset ascending
	unackedMap    map[uint64]*sendSeg // O(1) lookup by offset for QUIC-style packet ACKs
	sendFin       bool
	writeClosed   bool
	writeDeadline time.Time
	sendNotify    chan struct{}

	// Receive side
	recvMu       sync.Mutex
	recvNextOff  uint64            // next contiguous byte expected
	recvBuf      []byte            // contiguous unread bytes ready for Read()
	recvHead     int               // read cursor inside recvBuf (avoids O(N) memmove)
	ooo          map[uint64][]byte // out-of-order segments keyed by offset
	oooBytes     int64
	recvFin      bool
	recvFinOff   uint64
	readDeadline time.Time
	recvNotify   chan struct{}
	needSACK     bool
	lastSACKAt   time.Time
	pktsSinceAck int

	// Lifecycle
	closed      atomic.Bool
	lingering   atomic.Bool
	lingerUntil time.Time
	resetErr    atomic.Pointer[error]
	closeOnce   sync.Once
	doneCh      chan struct{}
}

func NewStream(id uint32, cb TransportCallbacks, maxRateBps float64, maxRecvWin uint32, globalSem *atomic.Int64, sharedPacer *Pacer, sessionFlight *atomic.Int64) *Stream {
	if maxRecvWin == 0 {
		maxRecvWin = profile.DefaultStreamWindow
	}
	pacer := sharedPacer
	if pacer == nil {
		pacer = NewPacer(maxRateBps)
	}
	s := &Stream{
		ID:            id,
		cb:            cb,
		pacer:         pacer,
		maxRecvWin:    maxRecvWin,
		globalSem:     globalSem,
		sessionFlight: sessionFlight,
		peerWindow:    maxRecvWin,
		sendNotify:    make(chan struct{}, 1),
		recvNotify:    make(chan struct{}, 1),
		unackedMap:    make(map[uint64]*sendSeg, 256),
		ooo:           make(map[uint64][]byte),
		doneCh:        make(chan struct{}),
	}
	return s
}

// Tick drives RTO/TLP retransmissions and delayed SACKs. Called periodically (e.g. every 10ms)
// by the parent Session's single timer goroutine (avoids per-stream goroutine overhead!).
func (s *Stream) Tick(now time.Time) {
	if s.closed.Load() {
		return
	}
	if s.lingering.Load() {
		s.sendMu.Lock()
		empty := len(s.unacked) == 0
		expired := !s.lingerUntil.IsZero() && now.After(s.lingerUntil)
		s.sendMu.Unlock()
		if empty || expired {
			s.closeInternal(true)
			return
		}
	}
	srtt, rttVar, loss := s.cb.GetRTTLoss()
	rto := srtt*2 + 4*rttVar
	if rto < minRTO {
		rto = minRTO
	}
	if rto > maxRTO {
		rto = maxRTO
	}
	tlpTimeout := srtt + 2*rttVar
	if tlpTimeout < 120*time.Millisecond {
		tlpTimeout = 120 * time.Millisecond
	}
	if tlpTimeout > 500*time.Millisecond {
		tlpTimeout = 500 * time.Millisecond
	}

	// 1. Check retransmissions & TLP
	type toSend struct {
		seg *sendSeg
		off uint64
		fin bool
		dat []byte
		dup bool
	}
	var retrans []toSend

	s.sendMu.Lock()
	if len(s.unacked) > 0 {
		// Retransmit timed-out segments with exponential per-segment backoff (prevents RTO storms!)
		// Since unacked is ordered by offset ascending (newest firstSent at tail), once we hit
		// a never-retransmitted segment younger than rto, no subsequent segment can be timed out!
		budget := 16
		for _, seg := range s.unacked {
			if seg.acked {
				continue
			}
			age := now.Sub(seg.lastSent)
			if seg.retrans == 0 && age < rto {
				break
			}
			shift := seg.retrans
			if shift > 3 {
				shift = 3
			}
			segRTO := rto << shift
			if segRTO > maxRTO {
				segRTO = maxRTO
			}
			if age >= segRTO {
				seg.lastSent = now
				seg.retrans++
				seg.refs.Add(1)
				retrans = append(retrans, toSend{
					seg: seg,
					off: seg.offset,
					fin: seg.fin,
					dat: seg.data,
					dup: (loss > 0.08 && seg.retrans >= 2),
				})
				budget--
				if budget == 0 {
					break
				}
			}
		}
		// Tail Loss Probe: if nothing timed out via RTO yet, but the newest segment has waited >= tlpTimeout
		if len(retrans) == 0 && len(s.unacked) <= 4 {
			head := s.unacked[0]
			if !head.acked && now.Sub(head.lastSent) >= tlpTimeout {
				head.lastSent = now
				head.retrans++
				head.refs.Add(1)
				retrans = append(retrans, toSend{
					seg: head,
					off: head.offset,
					fin: head.fin,
					dat: head.data,
					dup: loss > 0.04,
				})
			}
		}
	}
	s.sendMu.Unlock()

	for _, r := range retrans {
		s.pacer.OnLoss(int64(len(r.dat)), now)
		s.cb.SendData(s.ID, r.off, r.fin, r.dat, r.dup)
		r.seg.release()
	}

	// 2. Flush delayed SACK
	s.recvMu.Lock()
	if s.needSACK && now.Sub(s.lastSACKAt) >= sackDelay {
		cum, win, ranges := s.buildSACKLocked()
		s.needSACK = false
		s.pktsSinceAck = 0
		s.lastSACKAt = now
		s.recvMu.Unlock()
		s.cb.SendSACK(s.ID, cum, win, ranges)
		return
	}
	s.recvMu.Unlock()
}

// OnData handles an incoming FrameStreamDATA from the peer.
// Returns true if the segment was accepted into the stream (or was a duplicate of already-received
// data), and false if dropped due to receive-window overflow so the caller suppresses FrameAck.
func (s *Stream) OnData(offset uint64, fin bool, data []byte, now time.Time) bool {
	if s.closed.Load() {
		return true
	}

	var sendAckNow bool
	var cum uint64
	var win uint32
	var ranges []frame.SACKRange

	s.recvMu.Lock()
	end := offset + uint64(len(data))

	// Check stream window bound
	if end > s.recvNextOff+uint64(s.maxRecvWin) {
		// Beyond advertised window; send SACK with current window and drop excess WITHOUT ACKing!
		cum, win, ranges = s.buildSACKLocked()
		s.lastSACKAt = now
		s.needSACK = false
		s.recvMu.Unlock()
		s.cb.SendSACK(s.ID, cum, win, ranges)
		return false
	}

	if fin {
		s.recvFin = true
		s.recvFinOff = end
	}

	if end > s.recvNextOff {
		if offset <= s.recvNextOff {
			// Contiguous (possibly overlapping prefix)
			skip := s.recvNextOff - offset
			chunk := data[skip:]
			if len(chunk) > 0 {
				s.recvBuf = append(s.recvBuf, chunk...)
				s.recvNextOff += uint64(len(chunk))
				if s.globalSem != nil {
					s.globalSem.Add(int64(len(chunk)))
				}
			}
			// Drain any now-contiguous out-of-order segments
			s.drainOOOLocked()
			signalChan(s.recvNotify)
		} else {
			// Out-of-order segment: do NOT flood SACKs on every multipath-reordered packet!
			// Rate-limited SACKs (every 16 pkts or 8ms) prevent upload SACK storms on 4-path links.
			if existing, ok := s.ooo[offset]; !ok || len(data) > len(existing) {
				cp := make([]byte, len(data))
				copy(cp, data)
				diff := int64(len(cp) - len(existing))
				s.ooo[offset] = cp
				s.oooBytes += diff
				if s.globalSem != nil && diff > 0 {
					s.globalSem.Add(diff)
				}
			}
		}
	} else {
		// Duplicate packet: schedule SACK (rate-limited, no flood)
		s.needSACK = true
	}

	if s.recvFin && s.recvNextOff >= s.recvFinOff {
		signalChan(s.recvNotify)
		sendAckNow = true
	}

	s.pktsSinceAck++
	if sendAckNow || s.pktsSinceAck >= sackEveryPkts || (s.pktsSinceAck >= 2 && now.Sub(s.lastSACKAt) >= sackDelay) {
		cum, win, ranges = s.buildSACKLocked()
		s.needSACK = false
		s.pktsSinceAck = 0
		s.lastSACKAt = now
		sendAckNow = true
	} else {
		s.needSACK = true
	}
	s.recvMu.Unlock()

	if sendAckNow {
		s.cb.SendSACK(s.ID, cum, win, ranges)
	}
	return true
}

func (s *Stream) drainOOOLocked() {
	// Fast O(1) path for exact next offset (99.9%+ of fixed-MSS segments)
	for len(s.ooo) > 0 {
		if seg, ok := s.ooo[s.recvNextOff]; ok {
			s.recvBuf = append(s.recvBuf, seg...)
			s.recvNextOff += uint64(len(seg))
			delete(s.ooo, s.recvNextOff-uint64(len(seg)))
			s.oooBytes -= int64(len(seg))
			continue
		}
		// Fallback scan only if an overlapping segment exists
		progressed := false
		for off, seg := range s.ooo {
			end := off + uint64(len(seg))
			if end <= s.recvNextOff {
				delete(s.ooo, off)
				s.oooBytes -= int64(len(seg))
				if s.globalSem != nil {
					s.globalSem.Add(-int64(len(seg)))
				}
				progressed = true
				continue
			}
			if off <= s.recvNextOff {
				skip := s.recvNextOff - off
				chunk := seg[skip:]
				s.recvBuf = append(s.recvBuf, chunk...)
				s.recvNextOff += uint64(len(chunk))
				delete(s.ooo, off)
				s.oooBytes -= int64(len(seg))
				if s.globalSem != nil {
					s.globalSem.Add(int64(len(chunk)) - int64(len(seg)))
				}
				progressed = true
			}
		}
		if !progressed {
			break
		}
	}
}

func (s *Stream) buildSACKLocked() (uint64, uint32, []frame.SACKRange) {
	buffered := int64(len(s.recvBuf)-s.recvHead) + s.oooBytes
	avail := int64(s.maxRecvWin) - buffered
	if s.globalSem != nil {
		globalUsed := s.globalSem.Load()
		globalAvail := int64(profile.DefaultConnWindow) - globalUsed
		if globalAvail < avail {
			avail = globalAvail
		}
	}
	if avail < 0 {
		avail = 0
	}
	cumAck := s.recvNextOff
	if s.recvFin && s.recvNextOff >= s.recvFinOff {
		cumAck = s.recvFinOff + 1
	}
	// Packet-level ACKs are carried by Session's 4096-bit FrameAck bitmap; FrameStreamSACK
	// serves as an O(1) 17-byte flow-control & cumulative ACK update (zero OOO map scans!).
	return cumAck, uint32(avail), nil
}

// NotifySend wakes a goroutine blocked in Write (used when shared session cwnd frees up).
func (s *Stream) NotifySend() {
	signalChan(s.sendNotify)
}

// OnPacketsAckedBatch marks a batch of stream segments acknowledged under a SINGLE lock acquisition.
func (s *Stream) OnPacketsAckedBatch(offsets []uint64, minRTT time.Duration, now time.Time) {
	if s.closed.Load() || len(offsets) == 0 {
		return
	}
	var ackedBytes int64
	s.sendMu.Lock()
	for _, offset := range offsets {
		if seg := s.unackedMap[offset]; seg != nil && !seg.acked {
			seg.acked = true
			delete(s.unackedMap, offset)
			ackedBytes += int64(len(seg.data))
		}
	}
	if ackedBytes > 0 {
		s.inFlightBytes -= ackedBytes
		if s.inFlightBytes < 0 {
			s.inFlightBytes = 0
		}
		if s.sessionFlight != nil {
			if s.sessionFlight.Add(-ackedBytes) < 0 {
				s.sessionFlight.Store(0)
			}
		}
	}
	// O(1) amortized head compaction + pool release
	for len(s.unacked) > 0 && s.unacked[0].acked {
		seg := s.unacked[0]
		s.unacked[0] = nil
		s.unacked = s.unacked[1:]
		seg.release()
	}
	if len(s.unacked) == 0 {
		s.unacked = s.unacked[:0]
	}
	signalChan(s.sendNotify)
	s.sendMu.Unlock()

	if ackedBytes > 0 {
		s.pacer.OnAck(ackedBytes, minRTT, now)
	}
}

// OnPacketAcked marks a single stream segment acknowledged in O(1).
func (s *Stream) OnPacketAcked(offset uint64, fin bool, rtt time.Duration, now time.Time) {
	var one [1]uint64
	one[0] = offset
	s.OnPacketsAckedBatch(one[:], rtt, now)
}

// OnPacketLost immediately retransmits a single RACK-lost segment identified by Session's FrameAck.
func (s *Stream) OnPacketLost(offset uint64, now time.Time) {
	if s.closed.Load() {
		return
	}
	s.sendMu.Lock()
	seg := s.unackedMap[offset]
	if seg == nil || seg.acked {
		s.sendMu.Unlock()
		return
	}
	seg.lastSent = now
	seg.retrans++
	seg.refs.Add(1)
	off, fin, dat := seg.offset, seg.fin, seg.data
	s.sendMu.Unlock()

	s.pacer.OnLoss(int64(len(dat)), now)
	_, _, loss := s.cb.GetRTTLoss()
	// Only send 2x redundant RACK copies on 2nd+ retry (prevents 1st-hop duplicate storms when FEC is active!)
	s.cb.SendData(s.ID, off, fin, dat, loss > 0.08 && seg.retrans >= 2)
	seg.release()
}

// OnSACK processes a lightweight flow-control / cumulative ACK frame from the peer.
func (s *Stream) OnSACK(cumAck uint64, window uint32, ranges []frame.SACKRange, now time.Time) {
	if s.closed.Load() {
		return
	}
	var newlyAcked int64
	var rttSample time.Duration

	s.sendMu.Lock()
	if cumAck > s.sendUna {
		s.sendUna = cumAck
	}
	s.peerWindow = window

	for len(s.unacked) > 0 {
		seg := s.unacked[0]
		if seg.acked {
			s.unacked[0] = nil
			s.unacked = s.unacked[1:]
			seg.release()
			continue
		}
		segEnd := seg.offset + uint64(len(seg.data))
		ackTarget := segEnd
		if seg.fin {
			ackTarget = segEnd + 1
		}
		if ackTarget <= cumAck {
			seg.acked = true
			delete(s.unackedMap, seg.offset)
			newlyAcked += int64(len(seg.data))
			s.inFlightBytes -= int64(len(seg.data))
			if seg.retrans == 0 {
				rttSample = now.Sub(seg.firstSent)
			}
			s.unacked[0] = nil
			s.unacked = s.unacked[1:]
			seg.release()
			continue
		}
		break
	}
	if len(s.unacked) == 0 {
		s.unacked = s.unacked[:0]
	}
	// Also apply any selective ranges (used for O(1) notification of 0-RTT FEC-recovered stream segments!)
	for _, r := range ranges {
		if seg := s.unackedMap[r.Start]; seg != nil && !seg.acked {
			seg.acked = true
			delete(s.unackedMap, r.Start)
			newlyAcked += int64(len(seg.data))
			s.inFlightBytes -= int64(len(seg.data))
		}
	}
	for len(s.unacked) > 0 && s.unacked[0].acked {
		seg := s.unacked[0]
		s.unacked[0] = nil
		s.unacked = s.unacked[1:]
		seg.release()
	}
	if len(s.unacked) == 0 {
		s.unacked = s.unacked[:0]
	}
	if s.inFlightBytes < 0 {
		s.inFlightBytes = 0
	}
	signalChan(s.sendNotify)
	s.sendMu.Unlock()

	if newlyAcked > 0 {
		if s.sessionFlight != nil {
			if s.sessionFlight.Add(-newlyAcked) < 0 {
				s.sessionFlight.Store(0)
			}
		}
		srtt, _, _ := s.cb.GetRTTLoss()
		if rttSample > 0 && s.cb.ReportRTT != nil {
			s.cb.ReportRTT(rttSample)
		}
		if rttSample <= 0 {
			rttSample = srtt
		}
		s.pacer.OnAck(newlyAcked, rttSample, now)
	}
}

// WindowState returns current (cumAck, availWindow) for piggybacking FEC-recovered selective SACKs.
func (s *Stream) WindowState() (uint64, uint32) {
	s.recvMu.Lock()
	cum, win, _ := s.buildSACKLocked()
	s.recvMu.Unlock()
	return cum, win
}

// OnRST handles a remote stream reset.
func (s *Stream) OnRST(code uint16) {
	err := ErrStreamReset
	s.resetErr.CompareAndSwap(nil, &err)
	s.closeInternal(false)
}

// Read implements net.Conn.
func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		s.recvMu.Lock()
		if s.recvHead < len(s.recvBuf) {
			n := copy(p, s.recvBuf[s.recvHead:])
			s.recvHead += n
			// Reset slice cursor in O(1) when empty, or compact only if >256KiB wasted
			if s.recvHead == len(s.recvBuf) {
				s.recvBuf = s.recvBuf[:0]
				s.recvHead = 0
			} else if s.recvHead >= 256*1024 {
				rem := copy(s.recvBuf, s.recvBuf[s.recvHead:])
				s.recvBuf = s.recvBuf[:rem]
				s.recvHead = 0
			}
			if s.globalSem != nil {
				s.globalSem.Add(-int64(n))
			}
			// If window reopened significantly, schedule SACK update
			if int64(len(s.recvBuf)-s.recvHead) < int64(s.maxRecvWin)/2 {
				s.needSACK = true
			}
			s.recvMu.Unlock()
			return n, nil
		}
		if s.recvFin && s.recvNextOff >= s.recvFinOff {
			s.recvMu.Unlock()
			return 0, io.EOF
		}
		if errPtr := s.resetErr.Load(); errPtr != nil {
			s.recvMu.Unlock()
			return 0, *errPtr
		}
		if s.closed.Load() {
			s.recvMu.Unlock()
			return 0, io.EOF
		}
		dl := s.readDeadline
		s.recvMu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, ErrTimeout
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}

		select {
		case <-s.recvNotify:
			if timer != nil {
				timer.Stop()
			}
		case <-s.doneCh:
			if timer != nil {
				timer.Stop()
			}
		case <-timerCh:
			return 0, ErrTimeout
		}
	}
}

// Write implements net.Conn with BBR-inspired delivery-rate pacing and flow control.
func (s *Stream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	written := 0
	now := time.Now()
	srtt, _, loss := s.cb.GetRTTLoss()
	cwnd := s.pacer.Cwnd(srtt)

	for len(p) > 0 {
		if errPtr := s.resetErr.Load(); errPtr != nil {
			return written, *errPtr
		}
		if s.closed.Load() {
			return written, ErrStreamClosed
		}

		s.sendMu.Lock()
		if s.writeClosed || s.closed.Load() {
			s.sendMu.Unlock()
			return written, ErrStreamClosed
		}
		dl := s.writeDeadline
		// Effective window = min(cwnd, peerWindow), respecting session-wide BBR cwnd across concurrent streams!
		effWin := cwnd
		if int64(s.peerWindow) < effWin {
			effWin = int64(s.peerWindow)
		}
		// Always allow at least 1 MSS probe if nothing is in flight (prevents zero-window deadlock)
		if effWin < MaxSegmentPayload && len(s.unacked) == 0 {
			effWin = MaxSegmentPayload
		}
		avail := effWin - s.inFlightBytes
		if s.sessionFlight != nil {
			sessAvail := cwnd - s.sessionFlight.Load()
			if len(s.unacked) == 0 && sessAvail < MaxSegmentPayload {
				sessAvail = MaxSegmentPayload
			}
			if sessAvail < avail {
				avail = sessAvail
			}
		}
		if avail <= 0 {
			s.sendMu.Unlock()
			var timer *time.Timer
			var timerCh <-chan time.Time
			if !dl.IsZero() {
				rem := time.Until(dl)
				if rem <= 0 {
					return written, ErrTimeout
				}
				timer = time.NewTimer(rem)
				timerCh = timer.C
			}
			select {
			case <-s.sendNotify:
				if timer != nil {
					timer.Stop()
				}
			case <-s.doneCh:
				if timer != nil {
					timer.Stop()
				}
				return written, ErrStreamClosed
			case <-timerCh:
				return written, ErrTimeout
			}
			now = time.Now()
			srtt, _, loss = s.cb.GetRTTLoss()
			cwnd = s.pacer.Cwnd(srtt)
			continue
		}

		chunkLen := len(p)
		if chunkLen > MaxSegmentPayload {
			chunkLen = MaxSegmentPayload
		}
		if int64(chunkLen) > avail {
			chunkLen = int(avail)
		}

		seg := acquireSeg()
		copy(seg.buf[:chunkLen], p[:chunkLen])
		seg.data = seg.buf[:chunkLen]
		off := s.sendNextOff
		s.sendNextOff += uint64(chunkLen)
		seg.offset = off
		seg.firstSent = now
		seg.lastSent = now
		seg.refs.Add(1) // +1 for SendData call below
		s.unacked = append(s.unacked, seg)
		s.unackedMap[off] = seg
		s.inFlightBytes += int64(chunkLen)
		if s.sessionFlight != nil {
			s.sessionFlight.Add(int64(chunkLen))
		}
		s.sendMu.Unlock()

		// Pace transmission smoothly (drift-corrected token bucket); only refresh clock when sleeping!
		if wait := s.pacer.Reserve(chunkLen, now); wait > 0 {
			time.Sleep(wait)
			now = time.Now()
		}

		// Small interactive burst under loss gets proactive dual-path send (0-RTT loss recovery!)
		proactiveDup := loss > 0.02 && chunkLen <= 400 && len(p) == chunkLen
		s.cb.SendData(s.ID, off, false, seg.data, proactiveDup)
		seg.release()

		p = p[chunkLen:]
		written += chunkLen
	}
	return written, nil
}

// CloseWrite sends a graceful FIN while still allowing reads to drain.
func (s *Stream) CloseWrite() error {
	s.sendMu.Lock()
	if s.writeClosed || s.closed.Load() {
		s.sendMu.Unlock()
		return nil
	}
	s.writeClosed = true
	s.sendFin = true
	off := s.sendNextOff
	now := time.Now()
	finSeg := acquireSeg()
	finSeg.offset = off
	finSeg.fin = true
	finSeg.firstSent = now
	finSeg.lastSent = now
	s.unacked = append(s.unacked, finSeg)
	s.unackedMap[off] = finSeg
	s.sendMu.Unlock()

	_, _, loss := s.cb.GetRTTLoss()
	s.cb.SendData(s.ID, off, true, nil, loss > 0.01)
	return nil
}

// Close closes the stream gracefully, lingering briefly until pending data/FIN is ACKed
// so the peer never sees a premature RST while draining the final bytes.
func (s *Stream) Close() error {
	_ = s.CloseWrite()
	s.sendMu.Lock()
	hasPending := len(s.unacked) > 0
	if hasPending {
		s.lingerUntil = time.Now().Add(15 * time.Second)
		s.lingering.Store(true)
	}
	s.sendMu.Unlock()
	if !hasPending {
		s.closeInternal(false)
	}
	return nil
}

// Reset abruptly aborts the stream and notifies the peer.
func (s *Stream) Reset(code uint16) {
	s.closeInternal(true)
	if s.cb.SendRST != nil {
		s.cb.SendRST(s.ID, code)
	}
}

func (s *Stream) closeInternal(releaseAll bool) {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.doneCh)
		signalChan(s.recvNotify)
		signalChan(s.sendNotify)
		s.sendMu.Lock()
		if s.sessionFlight != nil && s.inFlightBytes > 0 {
			if s.sessionFlight.Add(-s.inFlightBytes) < 0 {
				s.sessionFlight.Store(0)
			}
		}
		s.inFlightBytes = 0
		for i, seg := range s.unacked {
			if seg != nil {
				s.unacked[i] = nil
				seg.release()
			}
		}
		s.unacked = nil
		clear(s.unackedMap)
		s.sendMu.Unlock()
		s.recvMu.Lock()
		if s.globalSem != nil {
			s.globalSem.Add(-(int64(len(s.recvBuf)-s.recvHead) + s.oooBytes))
		}
		s.recvBuf = nil
		s.recvHead = 0
		s.ooo = nil
		s.oooBytes = 0
		s.recvMu.Unlock()
		if s.cb.OnClosed != nil {
			s.cb.OnClosed(s.ID)
		}
	})
	_ = releaseAll
}

func (s *Stream) LocalAddr() net.Addr  { return s.cb.LocalAddr }
func (s *Stream) RemoteAddr() net.Addr { return s.cb.RemoteAddr }

func (s *Stream) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	return s.SetWriteDeadline(t)
}

func (s *Stream) SetReadDeadline(t time.Time) error {
	s.recvMu.Lock()
	s.readDeadline = t
	s.recvMu.Unlock()
	signalChan(s.recvNotify)
	return nil
}

func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.sendMu.Lock()
	s.writeDeadline = t
	s.sendMu.Unlock()
	signalChan(s.sendNotify)
	return nil
}

func isCoveredBySACK(start, end uint64, ranges []frame.SACKRange) bool {
	for _, r := range ranges {
		if r.Start <= start && r.End >= end {
			return true
		}
	}
	return false
}

func signalChan(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}
