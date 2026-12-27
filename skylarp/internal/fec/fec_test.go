package fec

import (
	"bytes"
	"math/rand"
	"testing"
	"time"
)

func TestFECVariableLengthRecoveryAndHARQ(t *testing.T) {
	enc := NewEncoder(16, 0, 0.001)
	dec := NewDecoder(true)
	now := time.Now()
	rng := rand.New(rand.NewSource(42))

	// Generate 16 variable-length packets
	orig := make([][]byte, 16)
	var genID uint32
	var repairs []RepairPacket
	for i := 0; i < 16; i++ {
		sz := 40 + rng.Intn(900)
		p := make([]byte, sz)
		rng.Read(p)
		orig[i] = p
		var idx uint8
		genID, idx, repairs = enc.AddSource(p, 0.20, now)
		if int(idx) != i {
			t.Fatalf("expected idx %d got %d", i, idx)
		}
	}
	if len(repairs) < 4 {
		t.Fatalf("expected >=4 repairs at 20%% loss, got %d", len(repairs))
	}

	// Simulate severe burst loss: drop 5 source packets (indices 1, 2, 7, 11, 15)
	dropped := map[int]bool{1: true, 2: true, 7: true, 11: true, 15: true}
	recoveredSet := make(map[string]bool)

	for i := 0; i < 16; i++ {
		if dropped[i] {
			continue
		}
		isNew, rec := dec.OnSource(genID, uint8(i), orig[i], now)
		if !isNew {
			t.Fatalf("expected new source %d", i)
		}
		recoveredSet[string(orig[i])] = true
		for _, r := range rec {
			recoveredSet[string(r)] = true
		}
	}

	// Deliver only 3 of the initial repairs -> deficit = 2 -> trigger HARQ!
	for i := 0; i < 3 && i < len(repairs); i++ {
		r := repairs[i]
		for _, rec := range dec.OnRepair(r.GenID, r.K, r.RepairIdx, r.Seed, r.Coded, now) {
			recoveredSet[string(rec)] = true
		}
	}
	if len(recoveredSet) == 16 {
		t.Fatal("should not have solved yet with only 14/16 rank")
	}

	// Poll HARQ after wait interval
	reqs := dec.PollHARQ(now.Add(100*time.Millisecond), 60*time.Millisecond)
	if len(reqs) != 1 || reqs[0].GenID != genID || reqs[0].Deficit != 2 {
		t.Fatalf("unexpected HARQ reqs: %+v", reqs)
	}

	// Sender generates fresh HARQ repairs and receiver solves all 5 missing packets!
	harqRepairs := enc.HandleHARQ(reqs[0].GenID, reqs[0].Deficit)
	if len(harqRepairs) < 2 {
		t.Fatalf("expected >=2 HARQ repairs, got %d", len(harqRepairs))
	}
	for _, r := range harqRepairs {
		for _, rec := range dec.OnRepair(r.GenID, r.K, r.RepairIdx, r.Seed, r.Coded, now.Add(120*time.Millisecond)) {
			recoveredSet[string(rec)] = true
		}
	}

	for i, p := range orig {
		if !recoveredSet[string(p)] {
			t.Fatalf("packet %d (len=%d) was NOT recovered!", i, len(p))
		}
	}
}

func TestAdaptiveRepairs(t *testing.T) {
	if r := ComputeRepairs(16, 0.0, 0.001, 0); r != 0 {
		t.Fatalf("clean path should emit 0 repairs, got %d", r)
	}
	r5 := ComputeRepairs(16, 0.05, 0.001, 0)
	r15 := ComputeRepairs(16, 0.15, 0.001, 0)
	if r5 < 2 || r15 <= r5 {
		t.Fatalf("unexpected adaptive repairs: 5%%=%d 15%%=%d", r5, r15)
	}
}

func TestGF256Inverses(t *testing.T) {
	for a := 1; a < 256; a++ {
		if mulTable[a][invTable[a]] != 1 {
			t.Fatalf("invalid inverse for %d", a)
		}
	}
	dst := make([]byte, 37)
	src := make([]byte, 37)
	for i := range src {
		src[i] = byte(i * 13)
	}
	gfMulAdd(dst, src, 0x53)
	gfScale(dst, invTable[0x53])
	if !bytes.Equal(dst, src) {
		t.Fatal("gfMulAdd/gfScale roundtrip mismatch")
	}
}
