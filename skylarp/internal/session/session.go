package session

import (
	"context"
	"crypto/cipher"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	scrypto "github.com/Lihaila/skylarp/internal/crypto"
	"github.com/Lihaila/skylarp/internal/fec"
	"github.com/Lihaila/skylarp/internal/frame"
	"github.com/Lihaila/skylarp/internal/mimic"
	"github.com/Lihaila/skylarp/internal/multipath"
	"github.com/Lihaila/skylarp/internal/profile"
	"github.com/Lihaila/skylarp/internal/shaper"
	"github.com/Lihaila/skylarp/internal/stream"
)

const (
	defaultKeepalive   = 15 * time.Second
	defaultIdleTimeout = 120 * time.Second
	pqChunkSize        = 400
)

var (
	ErrSessionClosed = errors.New("skylarp: session closed")
	ErrDialRejected  = errors.New("skylarp: remote rejected stream")
)

// Options configures a Session instance (used on both client and server).
type Options struct {
	IsClient       bool
	Mode           mimic.Mode
	ObfsAES        cipher.Block
	FECEnabled     bool
	FECGenSize     int
	FECMinRepairs  int
	FECTargetLoss  float64
	HARQEnabled    bool
	EnablePQ       bool
	EnableCalib    bool
	InitialMTU     int
	MaxRateBps     float64 // outbound stream pacing ceiling (bytes/sec)
	MaxStreamWin   uint32
	Keepalive      time.Duration
	IdleTimeout    time.Duration
	SendPacketFn   func(path *multipath.Path, wire []byte) error
	OnIncomingSYN  func(s *Session, st *stream.Stream, addr frame.Addr) error
	OnIncomingUDP  func(s *Session, assocID uint32, addr frame.Addr, data []byte)
	OnClosed       func(sessionID [8]byte)
	LocalAddr      net.Addr
	RemoteAddr     net.Addr
}

// Stats holds live session telemetry.
type Stats struct {
	SessionID [8]byte
	PQActive  bool
	Paths     int
	MinRTT    time.Duration
	SRTT      time.Duration
	LossRate  float64
	PMTU      int
	DropMin   int
	DropMax   int
	Streams   int
	TxBytes   uint64
	RxBytes   uint64
}

// Session is the central bidirectional skylarp transport state machine.
type Session struct {
	// Adaptive Stream FEC + HARQ (UDP uses full FEC+HARQ; bulk streams use adaptive 0-RTT FEC when loss >= 1.5%)
	opts         Options
	cipher       *scrypto.SessionCipher
	paths        *multipath.Manager
	shaper       *shaper.Shaper
	fecEnc       *fec.Encoder
	fecDec       *fec.Decoder
	streamFEC    *fec.Encoder // dedicated systematic GF(2^8) encoder for lossy-link TCP streams
	streamFECDec *fec.Decoder // dedicated decoder (no HARQ polling; stream RACK handles rare residual bursts)

	// Streams & shared session-wide BBRv2 pacer/congestion window
	streamMu      sync.RWMutex
	streams       map[uint32]*stream.Stream
	closedStreams map[uint32]struct{}
	earlyData     map[uint32][]earlyStreamSeg
	synWaiters    map[uint32]chan uint8
	nextStream    atomic.Uint32
	globalMem     atomic.Int64
	pacer         *stream.Pacer
	sessionFlight atomic.Int64

	// Client-side UDP associations
	udpMu       sync.RWMutex
	udpAssocs   map[uint32]*UDPConn
	nextAssoc   atomic.Uint32

	// QUIC-style 4096-bit session packet-number ACK & RACK trackers
	rxAck       rxAckTracker
	txAck       txAckTracker

	// Async ML-KEM-768 post-quantum upgrade state
	pqMu        sync.Mutex
	pqInit      *scrypto.PQInitiator
	pqChunks    map[uint8][]byte
	pqTotal     uint8
	pqRespCT    []byte // cached server ciphertext for retrying if PQResp chunks were lost
	pqDone      atomic.Bool

	// Shaper probe state
	probeCounter atomic.Uint32
	calibDone    atomic.Bool

	// Activity & lifecycle
	lastActive atomic.Int64
	txBytes    atomic.Uint64
	rxBytes    atomic.Uint64
	closed     atomic.Bool
	closeOnce  sync.Once
	doneCh     chan struct{}
	txCh       chan txJob
	fecCh      chan fecJob
	bufPool    sync.Pool
	rxPool     sync.Pool
	framePool  sync.Pool
}

type fecJob struct {
	sg     *fec.SealedGen
	rCount int
}

type earlyStreamSeg struct {
	offset uint64
	fin    bool
	data   []byte
	at     time.Time
}

type pktVisitor struct {
	*Session
	dropAck bool
}

func (v *pktVisitor) OnStreamDATA(streamID uint32, offset uint64, fin bool, data []byte) {
	if !v.Session.handleStreamData(streamID, offset, fin, data) {
		v.dropAck = true
	}
}

func (v *pktVisitor) OnFECData(genID uint32, idx uint8, payload []byte) {
	v.Session.handleFECData(genID, idx, payload, v)
}

type rxScratch struct {
	buf []byte
	pv  pktVisitor
}

type txJob struct {
	path        *multipath.Path
	frameBuf    *[]byte
	payloadLen  int
	streamID    uint32
	offset      uint64
	dataLen     int
	fin         bool
	applyShaper bool
}

func New(c *scrypto.SessionCipher, paths *multipath.Manager, opts Options) *Session {
	if opts.Keepalive <= 0 {
		opts.Keepalive = defaultKeepalive
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = defaultIdleTimeout
	}
	if opts.MaxStreamWin == 0 {
		opts.MaxStreamWin = profile.DefaultStreamWindow
	}
	if opts.InitialMTU <= 0 {
		opts.InitialMTU = shaper.DefaultMTU
	}
	s := &Session{
		opts:       opts,
		cipher:     c,
		paths:      paths,
		shaper:     shaper.New(opts.InitialMTU),
		streams:       make(map[uint32]*stream.Stream),
		closedStreams: make(map[uint32]struct{}),
		earlyData:     make(map[uint32][]earlyStreamSeg),
		synWaiters:    make(map[uint32]chan uint8),
		pacer:         stream.NewPacer(opts.MaxRateBps),
		udpAssocs:  make(map[uint32]*UDPConn),
		pqChunks:   make(map[uint8][]byte),
		doneCh:     make(chan struct{}),
		bufPool: sync.Pool{
			New: func() any {
				b := make([]byte, 0, profile.PacketPoolSize)
				return &b
			},
		},
		framePool: sync.Pool{
			New: func() any {
				b := make([]byte, 0, profile.PacketPoolSize)
				return &b
			},
		},
	}
	s.rxPool = sync.Pool{
		New: func() any {
			return &rxScratch{
				buf: make([]byte, 0, profile.PacketPoolSize),
				pv:  pktVisitor{Session: s},
			}
		},
	}
	if opts.FECEnabled {
		s.fecEnc = fec.NewEncoder(opts.FECGenSize, opts.FECMinRepairs, opts.FECTargetLoss)
		s.fecDec = fec.NewDecoder(opts.HARQEnabled)
		// K=28 systematic RLNC for TCP streams: much lower binomial variance than K=16
		// (achieves ~96% 0-RTT recovery at 12-13% loss with only 25% overhead vs tsubasa's 35.6%!)
		s.streamFEC = fec.NewEncoder(28, 0, 0.01)
		s.streamFECDec = fec.NewDecoder(false)
	}
	s.lastActive.Store(time.Now().UnixNano())

	// Enable multi-core parallel AES-256-GCM + sendmmsg TX workers when writing to real UDP sockets.
	if !profile.LowMemory && opts.SendPacketFn == nil {
		workers := runtime.GOMAXPROCS(0)
		if workers < 2 {
			workers = 2
		}
		if workers > 4 {
			workers = 4
		}
		s.txCh = make(chan txJob, 512)
		for i := 0; i < workers; i++ {
			go s.txWorker()
		}
		if opts.FECEnabled {
			s.fecCh = make(chan fecJob, 128)
			for i := 0; i < 2; i++ {
				go s.fecWorker()
			}
		}
	}

	go s.maintenanceLoop()
	if opts.IsClient {
		// Immediately ping all paths so the server registers every client path socket/NAT mapping on RTT #1
		go func() {
			now := time.Now().UnixNano()
			for _, p := range s.paths.AllPaths() {
				_, _ = s.sendOnPath(p, frame.AppendPing(nil, now, p.ID), false)
			}
		}()
		if opts.EnablePQ {
			go s.startPQUpgrade()
		}
	}
	if opts.EnableCalib {
		go s.runCalibration()
	}
	return s
}

func (s *Session) ID() [8]byte { return s.cipher.SessionID }
func (s *Session) Paths() *multipath.Manager { return s.paths }
func (s *Session) IsClosed() bool { return s.closed.Load() }

// Stats returns a snapshot of live session telemetry.
func (s *Session) Stats() Stats {
	minRTT, srtt, _, loss := s.paths.AggregateTelemetry()
	dmin, dmax := s.shaper.DropWindow()
	s.streamMu.RLock()
	scnt := len(s.streams)
	s.streamMu.RUnlock()
	// Use the higher of peer-reported TX loss and our measured RX loss so telemetry & FEC
	// immediately reflect asymmetric download packet loss!
	rxLoss := float64(s.paths.RxLossQ16()) / 65535.0
	if rxLoss > loss {
		loss = rxLoss
	}
	return Stats{
		SessionID: s.cipher.SessionID,
		PQActive:  s.cipher.IsPQActive(),
		Paths:     len(s.paths.AllPaths()),
		MinRTT:    minRTT,
		SRTT:      srtt,
		LossRate:  loss,
		PMTU:      s.shaper.PMTU(),
		DropMin:   dmin,
		DropMax:   dmax,
		Streams:   scnt,
		TxBytes:   s.txBytes.Load(),
		RxBytes:   s.rxBytes.Load(),
	}
}

// HandlePacket decrypts and dispatches a data packet (already unwrapped from outer obfs).
// rxConn is the server-side UDP socket that received the packet (nil on client), preserving
// strict 5-tuple NAT symmetry when the server listens on multiple ports.
func (s *Session) HandlePacket(packet []byte, rxConn net.PacketConn, remote *net.UDPAddr) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	sc := s.rxPool.Get().(*rxScratch)
	defer s.rxPool.Put(sc)

	plain, pathID, seq, err := s.cipher.Open(sc.buf, packet)
	if err != nil {
		return err
	}
	now := time.Now()
	s.lastActive.Store(now.UnixNano())
	s.rxBytes.Add(uint64(len(packet)))
	s.paths.RecordSessionRx(pathID, seq, len(packet), rxConn, remote, now)

	// Record all accepted packets in rxAck (including ACK-only so cumSeq never stalls on ACK holes),
	// while suppressing ACK-of-an-ACK emission when isAckOnly is true!
	isAckOnly := len(plain) > 0 && plain[0] == frame.TypeAck
	sc.pv.dropAck = false
	err = frame.Walk(plain, &sc.pv)
	if !sc.pv.dropAck {
		if sendNow, cumSeq, largest, words := s.rxAck.OnRecv(seq, isAckOnly, now); sendNow {
			ackBuf := frame.AppendAck(nil, cumSeq, largest, words)
			s.sendControlPayload(ackBuf)
		}
	}
	return err
}

// OpenStream opens a new reliable paced stream to addr with 0-RTT optimistic start:
// SYN is dispatched immediately (with background retries until SYNACK), and the stream is
// returned right away so the application's TLS ClientHello/HTTP request flies in the same RTT!
func (s *Session) OpenStream(ctx context.Context, addr frame.Addr) (*stream.Stream, error) {
	if s.closed.Load() {
		return nil, ErrSessionClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sid := s.nextStream.Add(1)
	st := s.createStream(sid)
	waitCh := make(chan uint8, 1)

	s.streamMu.Lock()
	s.streams[sid] = st
	s.synWaiters[sid] = waitCh
	s.streamMu.Unlock()

	synPayload := frame.AppendStreamSYN(nil, sid, addr)
	s.sendControlPayload(synPayload)

	// Background SYN reliability loop: retries SYN until SYNACK arrives or stream closes;
	// if server rejects the remote dial (status != 0), resets the stream cleanly.
	go func() {
		defer func() {
			s.streamMu.Lock()
			delete(s.synWaiters, sid)
			s.streamMu.Unlock()
		}()
		ticker := time.NewTicker(120 * time.Millisecond)
		defer ticker.Stop()
		timeout := time.NewTimer(10 * time.Second)
		defer timeout.Stop()
		for {
			select {
			case status := <-waitCh:
				if status != 0 {
					st.OnRST(1)
				}
				return
			case <-ticker.C:
				if s.closed.Load() {
					return
				}
				s.streamMu.RLock()
				_, alive := s.streams[sid]
				s.streamMu.RUnlock()
				if !alive {
					return
				}
				s.sendControlPayload(synPayload)
			case <-timeout.C:
				st.OnRST(2)
				return
			case <-s.doneCh:
				return
			}
		}
	}()

	return st, nil
}

// SendUDP sends a UDP datagram through the adaptive FEC + HARQ pipeline (or raw if FEC disabled).
func (s *Session) SendUDP(assocID uint32, addr frame.Addr, data []byte) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	inner := frame.AppendUDPData(make([]byte, 0, len(data)+32), assocID, addr, data)
	if !s.opts.FECEnabled || s.fecEnc == nil {
		return s.sendBulkPayload(inner)
	}

	_, _, _, loss := s.paths.AggregateTelemetry()
	now := time.Now()
	genID, idx, repairs := s.fecEnc.AddSource(inner, loss, now)

	// Systematic source packet sent immediately (0 added latency)
	srcFrame := frame.AppendFECData(make([]byte, 0, len(inner)+10), genID, idx, inner)
	if err := s.sendBulkPayload(srcFrame); err != nil {
		return err
	}
	s.sendRepairs(repairs)
	return nil
}

func (s *Session) sendRepairs(repairs []fec.RepairPacket) {
	for _, r := range repairs {
		rf := frame.AppendFECRepair(make([]byte, 0, len(r.Coded)+12), r.GenID, r.K, r.RepairIdx, r.Seed, r.Coded)
		_ = s.sendBulkPayload(rf)
	}
}

// streamFECRepairs returns the Shannon-efficient GF(2^8) repair count per K=28 stream generation.
// Clean links (<1.5% loss) return 0 (ZERO overhead!); lossy links recover >95% of drops in 0 RTTs
// while keeping wire overhead (~21-25% at 10-13% loss) far below tsubasa's 35.6%!
func (s *Session) streamFECRepairs() (int, float64) {
	if !s.opts.FECEnabled || s.streamFEC == nil {
		return 0, 0
	}
	_, _, _, loss := s.paths.AggregateTelemetry()
	if pl := s.pacer.LossRate(); pl > loss {
		loss = pl
	}
	switch {
	case loss < 0.015:
		return 0, loss
	case loss < 0.035:
		return 2, loss
	case loss < 0.065:
		return 4, loss
	case loss < 0.10:
		return 5, loss
	case loss < 0.14:
		return 7, loss
	case loss < 0.19:
		return 9, loss
	default:
		return 11, loss
	}
}

func (s *Session) enqueueStreamPayload(path *multipath.Path, fp *[]byte, payloadLen int, streamID uint32, offset uint64, dataLen int, fin bool) {
	if s.txCh != nil {
		job := txJob{
			path:        path,
			frameBuf:    fp,
			payloadLen:  payloadLen,
			streamID:    streamID,
			offset:      offset,
			dataLen:     dataLen,
			fin:         fin,
			applyShaper: true,
		}
		select {
		case s.txCh <- job:
			return
		case <-s.doneCh:
			*fp = (*fp)[:0]
			s.framePool.Put(fp)
			return
		}
	}
	p := (*fp)[:payloadLen]
	now := time.Now()
	if seq, err := s.sendOnPath(path, p, true); err == nil && seq > 0 && streamID != 0 {
		s.txAck.OnSend(seq, streamID, offset, dataLen, fin, path.ID, now)
	}
	*fp = (*fp)[:0]
	s.framePool.Put(fp)
}

func (s *Session) createStream(sid uint32) *stream.Stream {
	return stream.NewStream(sid, stream.TransportCallbacks{
		SendData: func(streamID uint32, offset uint64, fin bool, data []byte, redundant bool) {
			if redundant {
				for _, path := range s.paths.PickControl() {
					fp := s.framePool.Get().(*[]byte)
					p := frame.AppendStreamDATA((*fp)[:0], streamID, offset, fin, data)
					*fp = p
					s.enqueueStreamPayload(path, fp, len(p), streamID, offset, len(data), fin)
				}
				return
			}

			path := s.paths.PickBulk()
			if path == nil {
				return
			}

			// Adaptive Zero-RTT Stream FEC: only activates when real packet loss >= 1.5%!
			if rCount, loss := s.streamFECRepairs(); rCount > 0 && len(data) > 0 {
				var innerBuf [stream.MaxSegmentPayload + 32]byte
				inner := frame.AppendStreamDATA(innerBuf[:0], streamID, offset, fin, data)
				const streamGenFlag uint32 = 0x80000000

				if s.fecCh != nil {
					genID, idx, sg := s.streamFEC.AddSourceAsync(inner, time.Unix(0, s.lastActive.Load()))
					fp := s.framePool.Get().(*[]byte)
					p := frame.AppendFECData((*fp)[:0], genID|streamGenFlag, idx, inner)
					*fp = p
					s.enqueueStreamPayload(path, fp, len(p), streamID, offset, len(data), fin)
					if sg != nil {
						select {
						case s.fecCh <- fecJob{sg: sg, rCount: rCount}:
						default:
							sg.Release()
						}
					}
					return
				}

				now := time.Now()
				genID, idx, repairs := s.streamFEC.AddSourceWithRepairs(inner, loss, rCount, now)
				fp := s.framePool.Get().(*[]byte)
				p := frame.AppendFECData((*fp)[:0], genID|streamGenFlag, idx, inner)
				*fp = p
				s.enqueueStreamPayload(path, fp, len(p), streamID, offset, len(data), fin)

				for _, r := range repairs {
					rPath := s.paths.PickBulk()
					if rPath == nil {
						rPath = path
					}
					rfp := s.framePool.Get().(*[]byte)
					rp := frame.AppendFECRepair((*rfp)[:0], r.GenID|streamGenFlag, r.K, r.RepairIdx, r.Seed, r.Coded)
					*rfp = rp
					// streamID=0: repair packet is fire-and-forget (never RACK-retransmitted!)
					s.enqueueStreamPayload(rPath, rfp, len(rp), 0, 0, 0, false)
				}
				return
			}

			fp := s.framePool.Get().(*[]byte)
			p := frame.AppendStreamDATA((*fp)[:0], streamID, offset, fin, data)
			*fp = p
			s.enqueueStreamPayload(path, fp, len(p), streamID, offset, len(data), fin)
		},
		SendSACK: func(streamID uint32, cumAck uint64, window uint32, ranges []frame.SACKRange) {
			p := frame.AppendStreamSACK(make([]byte, 0, 20+len(ranges)*16), streamID, cumAck, window, ranges)
			s.sendControlPayload(p)
		},
		SendRST: func(streamID uint32, code uint16) {
			p := frame.AppendStreamRST(make([]byte, 0, 8), streamID, code)
			s.sendControlPayload(p)
		},
		GetRTTLoss: func() (time.Duration, time.Duration, float64) {
			_, srtt, rttVar, loss := s.paths.AggregateTelemetry()
			return srtt, rttVar, loss
		},
		ReportRTT: func(sample time.Duration) {
			now := time.Now()
			for _, p := range s.paths.AllPaths() {
				p.UpdateRTT(sample, now)
			}
		},
		OnClosed: func(streamID uint32) {
			s.streamMu.Lock()
			delete(s.streams, streamID)
			delete(s.earlyData, streamID)
			if len(s.closedStreams) > 4096 {
				clear(s.closedStreams)
			}
			s.closedStreams[streamID] = struct{}{}
			s.streamMu.Unlock()
		},
		LocalAddr:  s.opts.LocalAddr,
		RemoteAddr: s.opts.RemoteAddr,
	}, s.opts.MaxRateBps, s.opts.MaxStreamWin, &s.globalMem, s.pacer, &s.sessionFlight)
}

func (s *Session) sendOnPath(path *multipath.Path, inner []byte, applyShaper bool) (uint64, error) {
	if path == nil || s.closed.Load() {
		return 0, ErrSessionClosed
	}

	payload := inner
	if applyShaper {
		wireEst := len(inner) + scrypto.EnvelopeOverhead
		if s.opts.Mode == mimic.ModeTLS {
			wireEst += 5
		}
		if pad := s.shaper.PadBytes(wireEst); pad > 0 {
			payload = make([]byte, len(inner), len(inner)+pad+3)
			copy(payload, inner)
			payload = frame.AppendPad(payload, pad)
		}
	}

	bp := s.bufPool.Get().(*[]byte)
	defer s.bufPool.Put(bp)

	sealed, seq := s.cipher.Seal(*bp, payload, path.ID)
	wire := mimic.WrapDataPacket(s.opts.Mode, s.opts.ObfsAES, sealed)

	now := time.Now()
	path.RecordTx(len(wire), now)
	s.txBytes.Add(uint64(len(wire)))

	if s.opts.SendPacketFn != nil {
		return seq, s.opts.SendPacketFn(path, wire)
	}
	if conn := path.Conn(); conn != nil {
		_, err := conn.WriteTo(wire, path.RemoteAddr())
		return seq, err
	}
	return 0, ErrSessionClosed
}

// fecWorker computes GF(2^8) stream FEC repair packets asynchronously across CPU cores
// so Stream.Write never stalls on FEC encoding.
func (s *Session) fecWorker() {
	const streamGenFlag uint32 = 0x80000000
	for {
		select {
		case <-s.doneCh:
			return
		case fj := <-s.fecCh:
			if s.closed.Load() {
				return
			}
			repairs := fj.sg.GenerateRepairs(fj.rCount)
			fj.sg.Release()
			for _, r := range repairs {
				rPath := s.paths.PickBulk()
				if rPath == nil {
					continue
				}
				rfp := s.framePool.Get().(*[]byte)
				rp := frame.AppendFECRepair((*rfp)[:0], r.GenID|streamGenFlag, r.K, r.RepairIdx, r.Seed, r.Coded)
				*rfp = rp
				s.enqueueStreamPayload(rPath, rfp, len(rp), 0, 0, 0, false)
			}
		}
	}
}

// txWorker encrypts and batches outbound stream packets across multiple CPU cores using sendmmsg on Linux.
func (s *Session) txWorker() {
	var jobs [maxSendBatch]txJob
	var wireBufs [maxSendBatch]*[]byte
	var wireSlices [maxSendBatch][]byte
	var conns [maxSendBatch]net.PacketConn
	var dsts [maxSendBatch]*net.UDPAddr
	var ackBatch [maxSendBatch]txPktMeta

	for {
		select {
		case <-s.doneCh:
			return
		case jobs[0] = <-s.txCh:
		}
		n := 1
	drain:
		for n < maxSendBatch {
			select {
			case jobs[n] = <-s.txCh:
				n++
			default:
				break drain
			}
		}

		now := time.Now()
		valid := 0
		ackCount := 0
		for i := 0; i < n; i++ {
			j := jobs[i]
			inner := (*j.frameBuf)[:j.payloadLen]
			if j.path == nil || s.closed.Load() {
				*j.frameBuf = (*j.frameBuf)[:0]
				s.framePool.Put(j.frameBuf)
				continue
			}
			conn := j.path.Conn()
			dst := j.path.RemoteAddr()
			if conn == nil || dst == nil {
				*j.frameBuf = (*j.frameBuf)[:0]
				s.framePool.Put(j.frameBuf)
				continue
			}

			payload := inner
			if j.applyShaper {
				wireEst := len(inner) + scrypto.EnvelopeOverhead
				if s.opts.Mode == mimic.ModeTLS {
					wireEst += 5
				}
				if pad := s.shaper.PadBytes(wireEst); pad > 0 {
					payload = make([]byte, len(inner), len(inner)+pad+3)
					copy(payload, inner)
					payload = frame.AppendPad(payload, pad)
				}
			}

			bp := s.bufPool.Get().(*[]byte)
			sealed, seq := s.cipher.Seal(*bp, payload, j.path.ID)
			wire := mimic.WrapDataPacket(s.opts.Mode, s.opts.ObfsAES, sealed)

			// Return frameBuf immediately after Seal
			*j.frameBuf = (*j.frameBuf)[:0]
			s.framePool.Put(j.frameBuf)

			// Buffer stream data metadata so the whole batch acquires txAck.mu once before transmitting
			if j.streamID != 0 {
				ackBatch[ackCount] = txPktMeta{
					seq:      seq,
					streamID: j.streamID,
					offset:   j.offset,
					length:   j.dataLen,
					fin:      j.fin,
					pathID:   j.path.ID,
					sentAt:   now,
				}
				ackCount++
			}
			j.path.RecordTx(len(wire), now)
			s.txBytes.Add(uint64(len(wire)))

			wireBufs[valid] = bp
			wireSlices[valid] = wire
			conns[valid] = conn
			dsts[valid] = dst
			valid++
		}

		if ackCount > 0 {
			s.txAck.OnSendBatch(ackBatch[:ackCount])
		}

		// Flush contiguous runs targeting the same (conn, dst) via a single sendmmsg syscall!
		start := 0
		for start < valid {
			end := start + 1
			for end < valid && conns[end] == conns[start] && dsts[end] == dsts[start] {
				end++
			}
			_ = sendBatchUDP(conns[start], wireSlices[start:end], dsts[start])
			start = end
		}

		for i := 0; i < valid; i++ {
			s.bufPool.Put(wireBufs[i])
			wireBufs[i] = nil
			wireSlices[i] = nil
		}
	}
}

func (s *Session) sendBulkPayload(inner []byte) error {
	p := s.paths.PickBulk()
	if p == nil {
		return ErrSessionClosed
	}
	_, err := s.sendOnPath(p, inner, true)
	return err
}

func (s *Session) sendControlPayload(inner []byte) {
	targets := s.paths.PickControl()
	for _, p := range targets {
		_, _ = s.sendOnPath(p, inner, true)
	}
}

func (s *Session) maintenanceLoop() {
	// Also refresh cached telemetry every 100ms in slowTick (or when RTT/loss updates)
	fastTick := time.NewTicker(5 * time.Millisecond)
	slowTick := time.NewTicker(150 * time.Millisecond)
	defer fastTick.Stop()
	defer slowTick.Stop()

	lastPing := time.Time{}
	lastStats := time.Time{}

	for {
		select {
		case <-s.doneCh:
			return
		case now := <-fastTick.C:
			// 1. Tick all active streams outside streamMu to prevent RLock->Lock deadlock on linger close!
			s.streamMu.RLock()
			var activeStreams []*stream.Stream
			if len(s.streams) > 0 {
				activeStreams = make([]*stream.Stream, 0, len(s.streams))
				for _, st := range s.streams {
					activeStreams = append(activeStreams, st)
				}
			}
			s.streamMu.RUnlock()
			for _, st := range activeStreams {
				st.Tick(now)
			}

			// 1b. Flush delayed session packet-number ACK bitmap (5ms tail protection)
			if sendNow, cumSeq, largest, words := s.rxAck.FlushIfNeeded(now); sendNow {
				s.sendControlPayload(frame.AppendAck(nil, cumSeq, largest, words))
			}

			// 2. FEC idle flush + HARQ polling
			if s.opts.FECEnabled {
				minRTT, _, _, loss := s.paths.AggregateTelemetry()
				if s.fecEnc != nil {
					if repairs := s.fecEnc.FlushIfIdle(loss, now); len(repairs) > 0 {
						s.sendRepairs(repairs)
					}
				}
				if s.streamFEC != nil {
					if rCount, sloss := s.streamFECRepairs(); rCount > 0 {
						if repairs := s.streamFEC.FlushIfIdleWithRepairs(sloss, rCount, now); len(repairs) > 0 {
							const streamGenFlag uint32 = 0x80000000
							for _, r := range repairs {
								if rPath := s.paths.PickBulk(); rPath != nil {
									rfp := s.framePool.Get().(*[]byte)
									rp := frame.AppendFECRepair((*rfp)[:0], r.GenID|streamGenFlag, r.K, r.RepairIdx, r.Seed, r.Coded)
									*rfp = rp
									s.enqueueStreamPayload(rPath, rfp, len(rp), 0, 0, 0, false)
								}
							}
						}
					}
				}
				if s.fecDec != nil {
					if reqs := s.fecDec.PollHARQ(now, minRTT); len(reqs) > 0 {
						var buf []byte
						for _, rq := range reqs {
							buf = frame.AppendHARQReq(buf, rq.GenID, rq.Deficit)
						}
						s.sendControlPayload(buf)
					}
				}
			}

		case now := <-slowTick.C:
			s.paths.RefreshScheduler()
			// Check idle timeout
			lastAct := time.Unix(0, s.lastActive.Load())
			if now.Sub(lastAct) > s.opts.IdleTimeout {
				s.Close()
				return
			}

			// Per-path ping + loss telemetry feedback:
			// Fast convergence (every 200ms when active so adaptive Stream FEC locks on immediately!)
			active := now.Sub(lastAct) < 5*time.Second
			pingInterval := s.opts.Keepalive
			if active {
				pingInterval = 200 * time.Millisecond
			}
			if s.opts.IsClient {
				if lastPing.IsZero() || now.Sub(lastPing) >= pingInterval {
					lastPing = now
					stats := s.paths.BuildPathStats()
					for _, p := range s.paths.AllPaths() {
						var buf []byte
						buf = frame.AppendPing(buf, now.UnixNano(), p.ID)
						if len(stats) > 0 {
							buf = frame.AppendPathStats(buf, stats)
						}
						_, _ = s.sendOnPath(p, buf, false)
					}
				}
			} else if active && (lastStats.IsZero() || now.Sub(lastStats) >= 200*time.Millisecond) {
				lastStats = now
				stats := s.paths.BuildPathStats()
				if len(stats) > 0 {
					buf := frame.AppendPathStats(nil, stats)
					s.sendControlPayload(buf)
				}
			}
		}
	}
}

// startPQUpgrade runs the non-blocking ML-KEM-768 post-quantum key exchange in the background.
func (s *Session) startPQUpgrade() {
	pqInit, ekBytes, err := scrypto.NewPQInitiator()
	if err != nil {
		return
	}
	s.pqMu.Lock()
	s.pqInit = pqInit
	s.pqMu.Unlock()

	total := (len(ekBytes) + pqChunkSize - 1) / pqChunkSize
	for attempt := 0; attempt < 8 && !s.pqDone.Load() && !s.closed.Load(); attempt++ {
		for i := 0; i < total; i++ {
			start := i * pqChunkSize
			end := start + pqChunkSize
			if end > len(ekBytes) {
				end = len(ekBytes)
			}
			buf := frame.AppendPQChunk(nil, frame.TypePQInit, uint8(i), uint8(total), ekBytes[start:end])
			s.sendControlPayload(buf)
		}
		select {
		case <-s.doneCh:
			return
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// runCalibration probes PMTU and middlebox drop-window sizes asynchronously after startup.
func (s *Session) runCalibration() {
	// Wait briefly so initial handshake & path discovery settles
	select {
	case <-s.doneCh:
		return
	case <-time.After(250 * time.Millisecond):
	}
	for round := 0; round < 4; round++ {
		for _, targetWire := range shaper.ProbeSizes {
			if s.closed.Load() {
				return
			}
			overhead := scrypto.EnvelopeOverhead + 9 // 9 bytes for ProbeReq header
			if s.opts.Mode == mimic.ModeTLS {
				overhead += 5
			}
			padLen := targetWire - overhead
			if padLen < 0 {
				padLen = 0
			}
			pid := s.probeCounter.Add(1)
			buf := frame.AppendProbeReq(nil, pid, uint16(targetWire), padLen)
			s.shaper.RecordSent(targetWire)
			if p := s.paths.PickBulk(); p != nil {
				_, _ = s.sendOnPath(p, buf, false)
			}
		}
		select {
		case <-s.doneCh:
			return
		case <-time.After(180 * time.Millisecond):
		}
	}
	s.shaper.Calibrate()
	s.calibDone.Store(true)
}

// Close terminates the session, all streams, and all UDP associations.
func (s *Session) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.doneCh)

		s.streamMu.Lock()
		streams := make([]*stream.Stream, 0, len(s.streams))
		for _, st := range s.streams {
			streams = append(streams, st)
		}
		s.streams = make(map[uint32]*stream.Stream)
		s.streamMu.Unlock()
		for _, st := range streams {
			st.OnRST(0)
		}

		s.udpMu.Lock()
		udps := make([]*UDPConn, 0, len(s.udpAssocs))
		for _, u := range s.udpAssocs {
			udps = append(udps, u)
		}
		s.udpAssocs = make(map[uint32]*UDPConn)
		s.udpMu.Unlock()
		for _, u := range udps {
			_ = u.Close()
		}

		if s.opts.IsClient {
			s.paths.CloseAll()
		}
		if s.opts.OnClosed != nil {
			s.opts.OnClosed(s.cipher.SessionID)
		}
	})
	return nil
}

// --- frame.Visitor implementation ---

func (s *Session) OnPing(tsNano int64, pathID uint8) {
	lossQ16 := s.paths.RxLossQ16()
	pong := frame.AppendPong(nil, tsNano, pathID, lossQ16)
	if p := s.paths.GetPath(pathID); p != nil {
		_, _ = s.sendOnPath(p, pong, false)
	} else {
		s.sendControlPayload(pong)
	}
}

func (s *Session) OnPong(echoTsNano int64, rxPathID uint8, rxLossQ16 uint16) {
	now := time.Now()
	rtt := time.Duration(now.UnixNano() - echoTsNano)
	if p := s.paths.GetPath(rxPathID); p != nil {
		p.UpdateRTT(rtt, now)
		p.UpdatePeerLoss(rxLossQ16)
	}
}

func (s *Session) OnPathStats(stats []frame.PathStatEntry) {
	for _, st := range stats {
		if p := s.paths.GetPath(st.PathID); p != nil {
			p.UpdatePeerLoss(st.LossQ16)
		}
	}
}

func (s *Session) OnProbeReq(probeID uint32, wireLen uint16) {
	resp := frame.AppendProbeResp(nil, probeID, wireLen)
	s.sendControlPayload(resp)
}

func (s *Session) OnProbeResp(probeID uint32, wireLen uint16) {
	s.shaper.RecordAck(int(wireLen))
}

func (s *Session) OnAck(cumSeq, largestSeq uint64, words []uint64) {
	now := time.Now()
	_, srtt, rttVar, _ := s.paths.AggregateTelemetry()

	samePathWin := 2*rttVar + 20*time.Millisecond
	if samePathWin < 55*time.Millisecond {
		samePathWin = 55 * time.Millisecond
	}
	if samePathWin > 140*time.Millisecond {
		samePathWin = 140 * time.Millisecond
	}
	crossPathWin := srtt/2 + 2*rttVar
	if crossPathWin < 120*time.Millisecond {
		crossPathWin = 120 * time.Millisecond
	}
	if crossPathWin > 250*time.Millisecond {
		crossPathWin = 250 * time.Millisecond
	}

	acked, lost := s.txAck.OnAck(cumSeq, largestSeq, words, samePathWin, crossPathWin, now)

	// Update per-path RTT at most ONCE per path per ACK frame, and batch per-stream ACKs
	// under a single stream lock acquisition!
	if len(acked) > 0 {
		var pathMinRTT [multipath.MaxPaths]time.Duration
		var offsetsBuf [64]uint64
		offsets := offsetsBuf[:0]
		curStreamID := acked[0].streamID
		var curMinRTT time.Duration

		flushStream := func(sid uint32, offs []uint64, mr time.Duration) {
			if len(offs) == 0 {
				return
			}
			s.streamMu.RLock()
			st := s.streams[sid]
			s.streamMu.RUnlock()
			if st != nil {
				st.OnPacketsAckedBatch(offs, mr, now)
			}
		}

		for _, ev := range acked {
			if int(ev.pathID) < multipath.MaxPaths && ev.rtt > 0 {
				if pathMinRTT[ev.pathID] == 0 || ev.rtt < pathMinRTT[ev.pathID] {
					pathMinRTT[ev.pathID] = ev.rtt
				}
			}
			if ev.streamID != curStreamID {
				flushStream(curStreamID, offsets, curMinRTT)
				offsets = offsetsBuf[:0]
				curStreamID = ev.streamID
				curMinRTT = 0
			}
			offsets = append(offsets, ev.offset)
			if ev.rtt > 0 && (curMinRTT == 0 || ev.rtt < curMinRTT) {
				curMinRTT = ev.rtt
			}
		}
		flushStream(curStreamID, offsets, curMinRTT)

		for pid, rtt := range pathMinRTT {
			if rtt > 0 {
				if p := s.paths.GetPath(uint8(pid)); p != nil {
					p.UpdateRTT(rtt, now)
				}
			}
		}

		// Wake any sibling streams waiting on the shared session cwnd
		s.streamMu.RLock()
		if len(s.streams) > 1 {
			for _, st := range s.streams {
				st.NotifySend()
			}
		}
		s.streamMu.RUnlock()
	}

	// Trigger immediate 1-shot selective retransmit for RACK-lost packets
	if len(lost) > 0 {
		var cachedID uint32
		var cachedSt *stream.Stream
		for _, ev := range lost {
			if ev.streamID != cachedID {
				s.streamMu.RLock()
				cachedSt = s.streams[ev.streamID]
				s.streamMu.RUnlock()
				cachedID = ev.streamID
			}
			if cachedSt != nil {
				cachedSt.OnPacketLost(ev.offset, now)
			}
		}
	}
}

func (s *Session) OnClose(code uint16) {
	_ = s.Close()
}

func (s *Session) OnPQInit(seq, total uint8, chunk []byte) {
	if s.opts.IsClient || total == 0 || total > 16 {
		return
	}
	s.pqMu.Lock()
	// If already encapsulated and client retransmits PQInit (because PQResp was lost), re-send PQResp!
	if s.pqDone.Load() && len(s.pqRespCT) > 0 {
		ct := s.pqRespCT
		s.pqMu.Unlock()
		if seq == 0 {
			s.sendPQRespChunks(ct)
		}
		return
	}
	if _, exists := s.pqChunks[seq]; !exists {
		cp := make([]byte, len(chunk))
		copy(cp, chunk)
		s.pqChunks[seq] = cp
		s.pqTotal = total
	}
	if len(s.pqChunks) < int(total) {
		s.pqMu.Unlock()
		return
	}
	var full []byte
	for i := uint8(0); i < total; i++ {
		c, ok := s.pqChunks[i]
		if !ok {
			s.pqMu.Unlock()
			return
		}
		full = append(full, c...)
	}

	ss, ct, err := scrypto.PQEncapsulate(full)
	if err != nil {
		s.pqMu.Unlock()
		return
	}
	// Install Epoch 1 on RX while keeping TX on Epoch 0 until client confirms with an Epoch 1 packet!
	if err := s.cipher.InstallPQ(ss, false); err != nil {
		s.pqMu.Unlock()
		return
	}
	s.pqRespCT = ct
	s.pqDone.Store(true)
	s.pqMu.Unlock()

	s.sendPQRespChunks(ct)
}

func (s *Session) sendPQRespChunks(ct []byte) {
	respTotal := (len(ct) + pqChunkSize - 1) / pqChunkSize
	for i := 0; i < respTotal; i++ {
		start := i * pqChunkSize
		end := start + pqChunkSize
		if end > len(ct) {
			end = len(ct)
		}
		buf := frame.AppendPQChunk(nil, frame.TypePQResp, uint8(i), uint8(respTotal), ct[start:end])
		s.sendControlPayload(buf)
	}
}

func (s *Session) OnPQResp(seq, total uint8, chunk []byte) {
	if !s.opts.IsClient || total == 0 || total > 16 || s.pqDone.Load() {
		return
	}
	s.pqMu.Lock()
	if s.pqDone.Load() || s.pqInit == nil {
		s.pqMu.Unlock()
		return
	}
	if _, exists := s.pqChunks[seq]; !exists {
		cp := make([]byte, len(chunk))
		copy(cp, chunk)
		s.pqChunks[seq] = cp
		s.pqTotal = total
	}
	if len(s.pqChunks) < int(total) {
		s.pqMu.Unlock()
		return
	}
	var full []byte
	for i := uint8(0); i < total; i++ {
		c, ok := s.pqChunks[i]
		if !ok {
			s.pqMu.Unlock()
			return
		}
		full = append(full, c...)
	}
	pqInit := s.pqInit
	s.pqMu.Unlock()

	ss, err := pqInit.Decapsulate(full)
	if err != nil {
		return
	}
	if err := s.cipher.UpgradePQ(ss); err != nil {
		return
	}
	s.pqDone.Store(true)
}

func (s *Session) OnStreamSYN(streamID uint32, addr frame.Addr) {
	if s.opts.IsClient || s.opts.OnIncomingSYN == nil {
		return
	}
	s.streamMu.Lock()
	if _, exists := s.streams[streamID]; exists {
		// Duplicate SYN (client retransmitted because SYNACK was lost) -> re-send SYNACK!
		s.streamMu.Unlock()
		s.sendControlPayload(frame.AppendStreamSYNACK(nil, streamID, 0))
		return
	}
	st := s.createStream(streamID)
	s.streams[streamID] = st
	early := s.earlyData[streamID]
	delete(s.earlyData, streamID)
	s.streamMu.Unlock()

	if len(early) > 0 {
		now := time.Now()
		for _, seg := range early {
			st.OnData(seg.offset, seg.fin, seg.data, now)
		}
	}

	go func() {
		if err := s.opts.OnIncomingSYN(s, st, addr); err != nil {
			s.sendControlPayload(frame.AppendStreamSYNACK(nil, streamID, 1))
			st.Close()
			return
		}
		s.sendControlPayload(frame.AppendStreamSYNACK(nil, streamID, 0))
	}()
}

func (s *Session) OnStreamSYNACK(streamID uint32, status uint8) {
	s.streamMu.RLock()
	ch := s.synWaiters[streamID]
	s.streamMu.RUnlock()
	if ch != nil {
		select {
		case ch <- status:
		default:
		}
	}
}

func (s *Session) OnStreamDATA(streamID uint32, offset uint64, fin bool, data []byte) {
	s.handleStreamData(streamID, offset, fin, data)
}

func (s *Session) handleStreamData(streamID uint32, offset uint64, fin bool, data []byte) bool {
	s.streamMu.RLock()
	st := s.streams[streamID]
	s.streamMu.RUnlock()
	if st != nil {
		return st.OnData(offset, fin, data, time.Now())
	}
	// If this stream hasn't been opened yet on the server (0-RTT StreamDATA beat StreamSYN!),
	// buffer up to 64 early segments so zero 0-RTT packets are lost; if full, return false so
	// HandlePacket suppresses FrameAck and the sender retransmits cleanly once SYN completes!
	if !s.opts.IsClient {
		s.streamMu.Lock()
		if st = s.streams[streamID]; st != nil {
			s.streamMu.Unlock()
			return st.OnData(offset, fin, data, time.Now())
		}
		if _, wasClosed := s.closedStreams[streamID]; wasClosed {
			s.streamMu.Unlock()
			return true // stale duplicate for an already-closed stream; safe to ACK
		}
		if len(s.earlyData) < 64 && len(s.earlyData[streamID]) < 64 {
			cp := make([]byte, len(data))
			copy(cp, data)
			s.earlyData[streamID] = append(s.earlyData[streamID], earlyStreamSeg{
				offset: offset,
				fin:    fin,
				data:   cp,
				at:     time.Now(),
			})
			s.streamMu.Unlock()
			return true
		}
		s.streamMu.Unlock()
		return false
	}
	return false
}

func (s *Session) OnStreamSACK(streamID uint32, cumAck uint64, window uint32, ranges []frame.SACKRange) {
	s.streamMu.RLock()
	st := s.streams[streamID]
	s.streamMu.RUnlock()
	if st != nil {
		st.OnSACK(cumAck, window, ranges, time.Now())
	}
}

func (s *Session) OnStreamRST(streamID uint32, code uint16) {
	s.streamMu.RLock()
	st := s.streams[streamID]
	s.streamMu.RUnlock()
	if st != nil {
		st.OnRST(code)
	}
}

func (s *Session) OnUDPData(assocID uint32, addr frame.Addr, data []byte) {
	if s.opts.OnIncomingUDP != nil {
		s.opts.OnIncomingUDP(s, assocID, addr, data)
		return
	}
	s.udpMu.RLock()
	uc := s.udpAssocs[assocID]
	s.udpMu.RUnlock()
	if uc != nil {
		uc.deliver(addr, data)
	}
}

func (s *Session) deliverFECRecovered(recovered [][]byte) {
	if len(recovered) == 0 {
		return
	}
	// Track any recovered StreamDATA offsets so we can immediately notify the sender via a tiny
	// selective SACK — canceling unnecessary RACK retransmits before they even fire!
	var recStreamID uint32
	var recRanges [16]frame.SACKRange
	recCount := 0
	flushSACK := func() {
		if recCount == 0 {
			return
		}
		s.streamMu.RLock()
		st := s.streams[recStreamID]
		s.streamMu.RUnlock()
		if st != nil {
			cum, win := st.WindowState()
			buf := frame.AppendStreamSACK(make([]byte, 0, 20+recCount*16), recStreamID, cum, win, recRanges[:recCount])
			s.sendControlPayload(buf)
		}
		recCount = 0
	}

	for _, rec := range recovered {
		// Fast peek for recovered StreamDATA frame
		if len(rec) >= 16 && rec[0] == frame.TypeStreamDATA {
			sid := uint32(rec[1])<<24 | uint32(rec[2])<<16 | uint32(rec[3])<<8 | uint32(rec[4])
			off := uint64(rec[5])<<56 | uint64(rec[6])<<48 | uint64(rec[7])<<40 | uint64(rec[8])<<32 |
				uint64(rec[9])<<24 | uint64(rec[10])<<16 | uint64(rec[11])<<8 | uint64(rec[12])
			fin := (rec[13] & frame.StreamFlagFIN) != 0
			dlen := int(uint16(rec[14])<<8 | uint16(rec[15]))
			if 16+dlen <= len(rec) {
				if s.handleStreamData(sid, off, fin, rec[16:16+dlen]) {
					if recCount > 0 && (sid != recStreamID || recCount >= len(recRanges)) {
						flushSACK()
					}
					recStreamID = sid
					recRanges[recCount] = frame.SACKRange{Start: off, End: off + uint64(dlen)}
					recCount++
				}
			}
		} else {
			_ = frame.Walk(rec, s)
		}
	}
	flushSACK()
}

func (s *Session) OnFECData(genID uint32, idx uint8, payload []byte) {
	s.handleFECData(genID, idx, payload, s)
}

func (s *Session) handleFECData(genID uint32, idx uint8, payload []byte, v frame.Visitor) {
	dec := s.fecDec
	isStream := (genID & 0x80000000) != 0
	if isStream {
		dec = s.streamFECDec
		genID &^= 0x80000000
	}
	if dec == nil {
		_ = frame.Walk(payload, v)
		return
	}
	isNew, recovered := dec.OnSource(genID, idx, payload, time.Now())
	if isNew || isStream {
		// Always deliver StreamDATA frames even if an old FEC generation was evicted (Stream.OnData is idempotent!)
		_ = frame.Walk(payload, v)
	}
	s.deliverFECRecovered(recovered)
}

func (s *Session) OnFECRepair(genID uint32, k, repairIdx uint8, seed uint16, coded []byte) {
	dec := s.fecDec
	if (genID & 0x80000000) != 0 {
		dec = s.streamFECDec
		genID &^= 0x80000000
	}
	if dec == nil {
		return
	}
	recovered := dec.OnRepair(genID, k, repairIdx, seed, coded, time.Now())
	s.deliverFECRecovered(recovered)
}

func (s *Session) OnHARQReq(genID uint32, deficit uint8) {
	if s.fecEnc == nil {
		return
	}
	if repairs := s.fecEnc.HandleHARQ(genID, deficit); len(repairs) > 0 {
		s.sendRepairs(repairs)
	}
}
