package session

import (
	"testing"
	"time"
)

func TestRxAckHeadWordNoPollution(t *testing.T) {
	var rx rxAckTracker
	now := time.Now()

	// Packet 1 arrives, packet 2 is lost, then head advances to 10000 (word 156, bit 16).
	rx.OnRecv(1, false, now)
	rx.OnRecv(10000, false, now)

	// Late packet 1809 is 8191 behind 10000 (< 8192) and shares word (1809/64)%128 == (10000/64)%128
	// at bit 17 — the exact bit slot for future packet 10001!
	late := uint64(10000) - ackBitmapBits + 1
	rx.OnRecv(late, false, now)

	// Future packet 10001 is DROPPED; 10002 arrives.
	rx.OnRecv(10002, false, now)

	cum, largest, words := rx.buildLocked()
	if largest != 10002 {
		t.Fatalf("largest=%d want 10002", largest)
	}
	if cum >= 10001 {
		t.Fatalf("cumSeq=%d falsely covered dropped seq 10001", cum)
	}
	// Bit delta=1 (largest - 1 == 10001) MUST be 0!
	if len(words) == 0 {
		t.Fatal("expected non-empty selective ACK bitmap")
	}
	if (words[0] & (1 << 1)) != 0 {
		t.Fatalf("dropped packet 10001 was falsely ACKed due to head-word pollution! words[0]=%#x", words[0])
	}
	// Bit delta=0 (10002) and delta=2 (10000) MUST be 1.
	if (words[0]&(1<<0)) == 0 || (words[0]&(1<<2)) == 0 {
		t.Fatalf("expected 10002 and 10000 set in words[0]=%#x", words[0])
	}
}

func TestRxAckInitialGapNoFalseCumSeq(t *testing.T) {
	var rx rxAckTracker
	now := time.Now()
	// Packet 1 is dropped; packet 2 arrives first.
	rx.OnRecv(2, false, now)
	cum, largest, words := rx.buildLocked()
	if cum != 0 {
		t.Fatalf("cumSeq=%d want 0 when seq 1 was never received", cum)
	}
	if largest != 2 || len(words) == 0 || (words[0]&1) == 0 || (words[0]&2) != 0 {
		t.Fatalf("unexpected initial ACK: cum=%d largest=%d words=%#x", cum, largest, words)
	}
}
