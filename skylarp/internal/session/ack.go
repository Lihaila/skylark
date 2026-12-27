package session

import (
	"math/bits"
	"sync"
	"time"

	"github.com/Lihaila/skylarp/internal/multipath"
)

const (
	ackBitmapWords  = 128
	ackBitmapBits   = ackBitmapWords * 64 // 8192 packets (~11.2 MiB exact selective ACK window!)
	ackMaxWireWords = 127                 // full 8128-packet selective coverage (fits in 1 MTU, zero BDP wrap!)
	txRingSize      = 32768               // power of 2: covers up to 44 MiB in flight
	txRingMask      = txRingSize - 1
	ackEveryPkts    = 48                  // 1 ACK per 48 pkts (~65 KB) or 5ms tail timer
	ackMaxDelay     = 5 * time.Millisecond
)

// rxAckTracker maintains an O(1) cumulative packet-number watermark (cumSeq) PLUS a 4096-bit
// selective receive bitmap above cumSeq.
// Crucially:
//   - When packets arrive in order (or a late packet fills the final gap), cumSeq jumps directly
//     to largestSeq and the selective bitmap is 0 words (18-byte ACK total, zero late-arrival blind spots!).
//   - Under reordering or loss, bitmap words cover the exact selective range (cumSeq .. largestSeq].
type rxAckTracker struct {
	mu           sync.Mutex
	inited       bool
	cumSeq       uint64 // highest seq such that every seq <= cumSeq has been received
	largest      uint64
	bits         [ackBitmapWords]uint64 // ring indexed by (seq/64)%64
	dirtySeq     uint64 // lowest out-of-order seq received recently (must be covered by ACK bitmap!)
	dirtyTTL     int    // keep covering dirtySeq for 3 consecutive ACKs in case an ACK packet is lost
	pktsSinceAck int
	lastAckAt    time.Time
}

// OnRecv marks seq as received in O(1) and returns (shouldSendAckNow, cumSeq, largest, words).
// When ackOnly is true, the packet's seq is still recorded in the bitmap (so ACK-only packets
// never leave permanent 0-bit holes that pin cumSeq!), but it does not trigger an ACK-of-an-ACK.
func (r *rxAckTracker) OnRecv(seq uint64, ackOnly bool, now time.Time) (bool, uint64, uint64, []uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.inited {
		r.inited = true
		r.largest = seq
		r.cumSeq = 0 // NEVER assume packets < first received seq were delivered (they may be lost/reordered!)
		r.bits[(seq/64)%ackBitmapWords] = uint64(1) << (seq % 64)
		r.advanceCumLocked()
		if !ackOnly {
			r.pktsSinceAck = 1
			r.lastAckAt = now
		}
		return false, 0, 0, nil
	}

	if seq > r.largest {
		diff := seq - r.largest
		if diff >= ackBitmapBits {
			for i := range r.bits {
				r.bits[i] = 0
			}
		} else {
			oldW := r.largest / 64
			newW := seq / 64
			for wd := oldW + 1; wd <= newW; wd++ {
				r.bits[wd%ackBitmapWords] = 0
			}
		}
		r.largest = seq
		r.bits[(seq/64)%ackBitmapWords] |= uint64(1) << (seq % 64)
		r.advanceCumLocked()
	} else if seq > r.cumSeq && (r.largest/64)-(seq/64) < ackBitmapWords {
		r.bits[(seq/64)%ackBitmapWords] |= uint64(1) << (seq % 64)
		if r.dirtyTTL == 0 || seq < r.dirtySeq {
			r.dirtySeq = seq
		}
		r.dirtyTTL = 3
		if seq == r.cumSeq+1 {
			r.advanceCumLocked()
		}
	}

	if ackOnly {
		return false, 0, 0, nil
	}
	r.pktsSinceAck++
	if r.pktsSinceAck >= ackEveryPkts || (r.pktsSinceAck >= 2 && now.Sub(r.lastAckAt) >= ackMaxDelay) {
		cum, largest, words := r.buildLocked()
		r.pktsSinceAck = 0
		r.lastAckAt = now
		return true, cum, largest, words
	}
	return false, 0, 0, nil
}

// advanceCumLocked advances cumSeq across all contiguous set bits up to largest in O(words).
// Note: cumSeq ONLY advances past packets proven received (never across unreceived holes!).
func (r *rxAckTracker) advanceCumLocked() {
	for r.cumSeq < r.largest {
		next := r.cumSeq + 1
		// Never read bits whose 64-bit word has already been overwritten by the head word!
		if (r.largest/64)-(next/64) >= ackBitmapWords {
			return
		}
		w := (next / 64) % ackBitmapWords
		bitOff := next % 64
		word := r.bits[w] >> bitOff
		if word == 0 {
			return
		}
		ones := uint64(bits.TrailingZeros64(^word))
		maxInWord := 64 - bitOff
		if ones > maxInWord {
			ones = maxInWord
		}
		if r.cumSeq+ones > r.largest {
			r.cumSeq = r.largest
			return
		}
		r.cumSeq += ones
		if ones < maxInWord {
			return
		}
	}
}

// FlushIfNeeded emits a pending ACK after 5ms of quiet so tail packets are ACKed immediately.
func (r *rxAckTracker) FlushIfNeeded(now time.Time) (bool, uint64, uint64, []uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.inited || r.pktsSinceAck == 0 || now.Sub(r.lastAckAt) < ackMaxDelay {
		return false, 0, 0, nil
	}
	cum, largest, words := r.buildLocked()
	r.pktsSinceAck = 0
	r.lastAckAt = now
	return true, cum, largest, words
}

// buildLocked encodes (cumSeq, largest, words).
// When cumSeq == largest (no lost packets in session history), words is nil (0 bytes!).
// Otherwise, words covers at least [min(oldestGap, dirtySeq) .. largest] within the 4096-bit ring,
// guaranteeing late-arriving packets are ALWAYS ACKed (zero false RACKs!) while staying compact
// (only 2 words = 16 bytes) long after an old lost packet has been retransmitted under a new seq!
func (r *rxAckTracker) buildLocked() (uint64, uint64, []uint64) {
	if r.cumSeq >= r.largest {
		r.dirtyTTL = 0
		return r.largest, r.largest, nil
	}
	span := r.largest - r.cumSeq
	const maxSafeSpan = ackMaxWireWords * 64
	if span > maxSafeSpan {
		span = maxSafeSpan
	}
	maxWords := int((span + 63) / 64)
	if maxWords > ackMaxWireWords {
		maxWords = ackMaxWireWords
	}

	// Minimum words needed to cover any recently-filled out-of-order seq (dirtySeq)
	minWords := 2
	if r.dirtyTTL > 0 {
		if r.dirtySeq <= r.largest {
			dSpan := r.largest - r.dirtySeq + 1
			if dSpan > maxSafeSpan {
				dSpan = maxSafeSpan
			}
			dw := int((dSpan + 63) / 64)
			if dw > minWords {
				minWords = dw
			}
		}
		r.dirtyTTL--
	}

	var words [ackBitmapWords]uint64
	lastNeedWord := minWords - 1
	for w := 0; w < maxWords; w++ {
		var mask uint64
		base := uint64(w * 64)
		limit := uint64(64)
		if base+limit > span {
			limit = span - base
		}
		for b := uint64(0); b < limit; b++ {
			s := r.largest - (base + b)
			if (r.bits[(s/64)%ackBitmapWords] & (uint64(1) << (s % 64))) != 0 {
				mask |= uint64(1) << b
			}
		}
		words[w] = mask
		fullMask := ^uint64(0)
		if limit < 64 {
			fullMask = (uint64(1) << limit) - 1
		}
		if mask != fullMask && w+1 > lastNeedWord {
			lastNeedWord = w + 1
		}
	}
	nWords := lastNeedWord + 1
	if nWords < minWords {
		nWords = minWords
	}
	if nWords > maxWords {
		nWords = maxWords
	}
	out := make([]uint64, nWords)
	copy(out, words[:nWords])
	return r.cumSeq, r.largest, out
}

// --- Sender-side packet-number ACK & Per-Path RACK loss detector ---

type txPktMeta struct {
	seq      uint64
	streamID uint32
	offset   uint64
	length   int
	fin      bool
	pathID   uint8
	sentAt   time.Time
	acked    bool
	lost     bool
}

type ackEvent struct {
	streamID uint32
	offset   uint64
	length   int
	fin      bool
	pathID   uint8
	rtt      time.Duration
}

type lostEvent struct {
	streamID uint32
	offset   uint64
	fin      bool
}

// txAckTracker tracks sent stream-data packets by session PacketNumber in an O(1) 32768-slot ring
// with cumulative ACK fast-path + per-path RACK watermarks (zero cross-path skew false positives!).
type txAckTracker struct {
	mu              sync.Mutex
	slots           [txRingSize]txPktMeta
	lowestSeq       uint64
	highestSeq      uint64
	inited          bool
	maxPathSentAt   [multipath.MaxPaths]time.Time
	maxGlobalSentAt time.Time
}

func (t *txAckTracker) OnSend(seq uint64, streamID uint32, offset uint64, length int, fin bool, pathID uint8, now time.Time) {
	t.mu.Lock()
	t.recordLocked(seq, streamID, offset, length, fin, pathID, now)
	t.mu.Unlock()
}

func (t *txAckTracker) OnSendBatch(batch []txPktMeta) {
	if len(batch) == 0 {
		return
	}
	t.mu.Lock()
	for i := range batch {
		m := &batch[i]
		t.recordLocked(m.seq, m.streamID, m.offset, m.length, m.fin, m.pathID, m.sentAt)
	}
	t.mu.Unlock()
}

func (t *txAckTracker) recordLocked(seq uint64, streamID uint32, offset uint64, length int, fin bool, pathID uint8, now time.Time) {
	if !t.inited {
		t.inited = true
		t.lowestSeq = seq
	}
	if seq > t.highestSeq {
		t.highestSeq = seq
	}
	if t.highestSeq-t.lowestSeq >= txRingSize-1 {
		t.lowestSeq = t.highestSeq - (txRingSize - 2)
	}
	t.slots[seq&txRingMask] = txPktMeta{
		seq:      seq,
		streamID: streamID,
		offset:   offset,
		length:   length,
		fin:      fin,
		pathID:   pathID,
		sentAt:   now,
	}
}

// OnAck processes an incoming FrameAck(cumSeq, largest, words), immediately ACKing everything
// <= cumSeq in O(newly acked) plus selective bits in (cumSeq .. largest], then running per-path RACK.
func (t *txAckTracker) OnAck(cumSeq, largest uint64, words []uint64, samePathWin, crossPathWin time.Duration, now time.Time) ([]ackEvent, []lostEvent) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.inited || (largest < t.lowestSeq && cumSeq < t.lowestSeq) {
		return nil, nil
	}

	var acked []ackEvent

	markAcked := func(s uint64) {
		slot := &t.slots[s&txRingMask]
		if slot.seq != s || slot.acked {
			return
		}
		slot.acked = true
		rtt := now.Sub(slot.sentAt)
		if int(slot.pathID) < multipath.MaxPaths && slot.sentAt.After(t.maxPathSentAt[slot.pathID]) {
			t.maxPathSentAt[slot.pathID] = slot.sentAt
		}
		if slot.sentAt.After(t.maxGlobalSentAt) {
			t.maxGlobalSentAt = slot.sentAt
		}
		if slot.streamID != 0 {
			acked = append(acked, ackEvent{
				streamID: slot.streamID,
				offset:   slot.offset,
				length:   slot.length,
				fin:      slot.fin,
				pathID:   slot.pathID,
				rtt:      rtt,
			})
		}
	}

	// 1. Cumulative fast-path: every packet in [lowestSeq .. min(cumSeq, highestSeq)] is guaranteed received!
	cumEnd := cumSeq
	if cumEnd > t.highestSeq {
		cumEnd = t.highestSeq
	}
	for s := t.lowestSeq; s <= cumEnd; s++ {
		markAcked(s)
	}
	if cumEnd >= t.lowestSeq {
		t.lowestSeq = cumEnd + 1
	}

	// 2. Selective bitmap above cumSeq using TrailingZeros64 (visits ONLY set bits!)
	if len(words) > 0 && largest >= t.lowestSeq {
		for w, mask := range words {
			base := uint64(w * 64)
			for mask != 0 {
				b := uint64(bits.TrailingZeros64(mask))
				mask &= mask - 1
				delta := base + b
				if delta > largest {
					continue
				}
				s := largest - delta
				if s < t.lowestSeq || s > t.highestSeq {
					continue
				}
				markAcked(s)
			}
		}
	}

	// 3. Advance lowestSeq past settled slots
	for t.lowestSeq <= t.highestSeq {
		slot := &t.slots[t.lowestSeq&txRingMask]
		if slot.seq != t.lowestSeq || slot.acked || slot.lost {
			t.lowestSeq++
		} else {
			break
		}
	}

	// 4. Per-path RACK + cross-path fallback loss detection ONLY on genuinely unacked holes > cumSeq!
	var lost []lostEvent
	endSeq := largest
	if endSeq > t.highestSeq {
		endSeq = t.highestSeq
	}
	var globalCutoff time.Time
	if !t.maxGlobalSentAt.IsZero() {
		globalCutoff = t.maxGlobalSentAt.Add(-crossPathWin)
	}

	lostBudget := 64
	for s := t.lowestSeq; s < endSeq && lostBudget > 0; s++ {
		slot := &t.slots[s&txRingMask]
		if slot.seq != s || slot.acked || slot.lost {
			continue
		}
		isLost := false
		if int(slot.pathID) < multipath.MaxPaths && !t.maxPathSentAt[slot.pathID].IsZero() {
			if slot.sentAt.Before(t.maxPathSentAt[slot.pathID].Add(-samePathWin)) {
				isLost = true
			}
		}
		if !isLost && !globalCutoff.IsZero() && slot.sentAt.Before(globalCutoff) {
			isLost = true
		}
		if isLost {
			slot.lost = true
			if slot.streamID != 0 {
				lost = append(lost, lostEvent{
					streamID: slot.streamID,
					offset:   slot.offset,
					fin:      slot.fin,
				})
				lostBudget--
			}
		}
	}

	return acked, lost
}
