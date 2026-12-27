package crypto

import (
	"sync"
	"time"
)

const (
	replayWords = 256
	replaySize  = replayWords * 64 // 16384-packet sliding window (high-BDP multipath friendly)
)

// ReplayWindow is a thread-safe 16384-bit sliding replay filter.
// Accept must ONLY be called after AEAD authentication succeeds.
type ReplayWindow struct {
	mu      sync.Mutex
	maxSeq  uint64
	inited  bool
	bitmap  [replayWords]uint64
}

// Check returns true if seq is not a duplicate and is within the window.
func (w *ReplayWindow) Check(seq uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.checkLocked(seq)
}

func (w *ReplayWindow) checkLocked(seq uint64) bool {
	if !w.inited {
		return true
	}
	if seq > w.maxSeq {
		return true
	}
	// Strict 64-bit word bound prevents late packets from colliding with future bits in maxSeq's head word!
	if (w.maxSeq/64)-(seq/64) >= replayWords {
		return false
	}
	word := (seq / 64) % replayWords
	bit := seq % 64
	return (w.bitmap[word] & (uint64(1) << bit)) == 0
}

// Accept marks seq as seen. Returns false if it was already seen or too old.
func (w *ReplayWindow) Accept(seq uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.inited {
		w.inited = true
		w.maxSeq = seq
		w.bitmap[(seq/64)%replayWords] = uint64(1) << (seq % 64)
		return true
	}

	if seq > w.maxSeq {
		diff := seq - w.maxSeq
		if diff >= replaySize {
			for i := range w.bitmap {
				w.bitmap[i] = 0
			}
		} else {
			oldWord := w.maxSeq / 64
			newWord := seq / 64
			for wd := oldWord + 1; wd <= newWord; wd++ {
				w.bitmap[wd%replayWords] = 0
			}
		}
		w.maxSeq = seq
		w.bitmap[(seq/64)%replayWords] |= uint64(1) << (seq % 64)
		return true
	}

	// Strict 64-bit word bound prevents late packets from polluting future bits in maxSeq's head word!
	if (w.maxSeq/64)-(seq/64) >= replayWords {
		return false
	}
	word := (seq / 64) % replayWords
	bit := seq % 64
	mask := uint64(1) << bit
	if (w.bitmap[word] & mask) != 0 {
		return false
	}
	w.bitmap[word] |= mask
	return true
}

// MaxSeq returns the highest accepted sequence number.
func (w *ReplayWindow) MaxSeq() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.maxSeq
}

// SeenKeyCache tracks ephemeral client handshake keys within the timestamp window
// to reject replayed ClientHello packets.
type SeenKeyCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	maxSize int
	seen    map[[32]byte]time.Time
	lastGC  time.Time
}

func NewSeenKeyCache(ttl time.Duration, maxSize int) *SeenKeyCache {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if maxSize <= 0 {
		maxSize = 65536
	}
	return &SeenKeyCache{
		ttl:     ttl,
		maxSize: maxSize,
		seen:    make(map[[32]byte]time.Time, 1024),
		lastGC:  time.Now(),
	}
}

// Add returns true if key was newly inserted, or false if it was already seen.
func (c *SeenKeyCache) Add(key [32]byte, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	if exp, ok := c.seen[key]; ok && now.Before(exp) {
		return false
	}
	if len(c.seen) >= c.maxSize || now.Sub(c.lastGC) > 30*time.Second {
		for k, exp := range c.seen {
			if !now.Before(exp) {
				delete(c.seen, k)
			}
		}
		c.lastGC = now
		if len(c.seen) >= c.maxSize {
			// Evict oldest arbitrary entries if still full under flood
			evict := len(c.seen) / 4
			for k := range c.seen {
				delete(c.seen, k)
				evict--
				if evict <= 0 {
					break
				}
			}
		}
	}
	c.seen[key] = now.Add(c.ttl)
	return true
}
