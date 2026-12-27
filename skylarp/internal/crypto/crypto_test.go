package crypto

import (
	"bytes"
	"testing"
	"time"
)

func TestHandshakeReplayAndPQUpgrade(t *testing.T) {
	reg, err := NewUserRegistry(map[string]string{
		"alice": "secret-alice-123",
		"bob":   "secret-bob-456",
	})
	if err != nil {
		t.Fatal(err)
	}
	seen := NewSeenKeyCache(5*time.Minute, 1024)
	aliceEntry, err := NewUserEntry("alice", "secret-alice-123")
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	ch, chBytes, err := NewClientHandshake(aliceEntry, FlagFEC|FlagHARQ|FlagStreams|FlagPQ, now)
	if err != nil {
		t.Fatal(err)
	}

	// Valid accept
	res, err := AcceptClientHello(reg, seen, chBytes, FlagFEC|FlagHARQ|FlagStreams|FlagPQ, now)
	if err != nil {
		t.Fatalf("accept failed: %v", err)
	}
	if res.User.ID != "alice" {
		t.Fatalf("expected user alice, got %q", res.User.ID)
	}

	// Replay of exact same ClientHello MUST fail
	if _, err := AcceptClientHello(reg, seen, chBytes, FlagStreams, now); err != ErrReplayHandshake {
		t.Fatalf("expected ErrReplayHandshake, got %v", err)
	}

	// Stale timestamp MUST fail
	if _, err := AcceptClientHello(reg, seen, chBytes, FlagStreams, now.Add(5*time.Minute)); err != ErrStaleHandshake {
		t.Fatalf("expected ErrStaleHandshake, got %v", err)
	}

	clientCipher, _, err := ch.Finish(res.ServerHello)
	if err != nil {
		t.Fatalf("client finish failed: %v", err)
	}
	serverCipher := res.Cipher

	// Epoch 0 data roundtrip + out-of-order + replay rejection
	pkt1, seq1 := clientCipher.Seal(nil, []byte("hello-epoch-0"), 2)
	pkt2, seq2 := clientCipher.Seal(nil, []byte("second-packet"), 3)
	if seq1 != 1 || seq2 != 2 {
		t.Fatalf("unexpected seqs %d %d", seq1, seq2)
	}

	// Deliver pkt2 before pkt1 (multipath reordering!)
	p2Copy := append([]byte(nil), pkt2...)
	plain2, pid2, gotSeq2, err := serverCipher.Open(nil, p2Copy)
	if err != nil || !bytes.Equal(plain2, []byte("second-packet")) || pid2 != 3 || gotSeq2 != 2 {
		t.Fatalf("open pkt2 failed: err=%v plain=%q pid=%d seq=%d", err, plain2, pid2, gotSeq2)
	}
	p1Copy := append([]byte(nil), pkt1...)
	plain1, pid1, gotSeq1, err := serverCipher.Open(nil, p1Copy)
	if err != nil || !bytes.Equal(plain1, []byte("hello-epoch-0")) || pid1 != 2 || gotSeq1 != 1 {
		t.Fatalf("open pkt1 failed: err=%v plain=%q pid=%d seq=%d", err, plain1, pid1, gotSeq1)
	}

	// Replay pkt1 MUST fail
	if _, _, _, err := serverCipher.Open(nil, append([]byte(nil), pkt1...)); err != ErrReplay {
		t.Fatalf("expected ErrReplay on duplicate packet, got %v", err)
	}

	// Post-Quantum ML-KEM-768 Epoch 1 upgrade
	pqInit, ek, err := NewPQInitiator()
	if err != nil {
		t.Fatal(err)
	}
	ssSrv, ct, err := PQEncapsulate(ek)
	if err != nil {
		t.Fatal(err)
	}
	ssCli, err := pqInit.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ssSrv, ssCli) {
		t.Fatal("mlkem shared secrets mismatch")
	}

	// Upgrade server first, send an Epoch 0 packet still in flight from client -> must still decrypt!
	if err := serverCipher.UpgradePQ(ssSrv); err != nil {
		t.Fatal(err)
	}
	inFlightE0, _ := clientCipher.Seal(nil, []byte("in-flight-epoch-0"), 1)
	plainE0, _, _, err := serverCipher.Open(nil, inFlightE0)
	if err != nil || !bytes.Equal(plainE0, []byte("in-flight-epoch-0")) {
		t.Fatalf("in-flight epoch 0 failed after server PQ upgrade: %v", err)
	}

	// Upgrade client and verify Epoch 1 bidirectional
	if err := clientCipher.UpgradePQ(ssCli); err != nil {
		t.Fatal(err)
	}
	if !clientCipher.IsPQActive() || !serverCipher.IsPQActive() {
		t.Fatal("expected PQ active on both ends")
	}
	pktE1, _ := clientCipher.Seal(nil, []byte("post-quantum-protected"), 0)
	plainE1, _, _, err := serverCipher.Open(nil, pktE1)
	if err != nil || !bytes.Equal(plainE1, []byte("post-quantum-protected")) {
		t.Fatalf("epoch 1 open failed: %v", err)
	}
}

func TestReplayWindowHeadWordNoPollution(t *testing.T) {
	var rw ReplayWindow
	// Advance head to 20000 (word 312, bit 32).
	if !rw.Accept(20000) {
		t.Fatal("Accept(20000) failed")
	}
	// Late packet in the exact same modular word (20000 - replaySize + 1 = 3617):
	// diff == replaySize-1 < replaySize, yet shares head word 312%256 with future seq 20001!
	late := uint64(20000) - replaySize + 1
	if rw.Accept(late) {
		t.Fatalf("late packet seq=%d sharing head word must be rejected", late)
	}
	// Advance past 20001 so 20001 arrives slightly out of order; it MUST NOT be falsely marked as replay!
	if !rw.Accept(20002) {
		t.Fatal("Accept(20002) failed")
	}
	if !rw.Accept(20001) {
		t.Fatal("Accept(20001) was falsely rejected due to head-word pollution!")
	}
}
