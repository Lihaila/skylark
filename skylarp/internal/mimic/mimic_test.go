package mimic

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"

	scrypto "github.com/Lihaila/skylarp/internal/crypto"
)

func TestRFC9001InitialKeyVector(t *testing.T) {
	// RFC 9001 Appendix A.1 test vector DCID: 0x8394c8f03e515708
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	ck, err := deriveQUICInitialKeys(dcid, true)
	if err != nil {
		t.Fatal(err)
	}
	wantClientIV, _ := hex.DecodeString("fa044b2f42a3fd3b46fb255c")
	if !bytes.Equal(ck.iv[:], wantClientIV) {
		t.Fatalf("client initial IV mismatch: got %x want %x", ck.iv[:], wantClientIV)
	}

	sk, err := deriveQUICInitialKeys(dcid, false)
	if err != nil {
		t.Fatal(err)
	}
	wantServerIV, _ := hex.DecodeString("0ac1493ca1905853b0bba03e")
	if !bytes.Equal(sk.iv[:], wantServerIV) {
		t.Fatalf("server initial IV mismatch: got %x want %x", sk.iv[:], wantServerIV)
	}
}

func TestQUICInitialHandshakeAndProberDetection(t *testing.T) {
	reg, err := scrypto.NewUserRegistry(map[string]string{"": "test-pass-quic"})
	if err != nil {
		t.Fatal(err)
	}
	entry, _ := scrypto.NewUserEntry("", "test-pass-quic")
	ch, chRaw, err := scrypto.NewClientHandshake(entry, scrypto.FlagStreams, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	wireCH, dcid, scid, err := WrapQUICClientInitial(entry, "www.bing.com", chRaw)
	if err != nil {
		t.Fatal(err)
	}
	if len(wireCH) < 1200 {
		t.Fatalf("QUIC Initial packet too short: %d", len(wireCH))
	}
	if !IsQUICLongHeader(wireCH) {
		t.Fatal("expected valid QUIC v1 Long Header")
	}

	gotCH, matched, gotDCID, gotSCID, sni, err := UnwrapQUICClientInitial(reg, wireCH)
	if err != nil {
		t.Fatalf("unwrap failed: %v", err)
	}
	if sni != "www.bing.com" || matched == nil || !bytes.Equal(gotCH, chRaw) {
		t.Fatalf("mismatch sni=%q matched=%v", sni, matched)
	}
	if !bytes.Equal(gotDCID, dcid[:]) || !bytes.Equal(gotSCID, scid[:]) {
		t.Fatal("dcid/scid mismatch")
	}

	// Wrong password prober MUST fail with ErrNoEmbeddedSlot while still extracting SNI!
	otherReg, _ := scrypto.NewUserRegistry(map[string]string{"": "completely-different-pass"})
	_, _, _, _, probeSNI, perr := UnwrapQUICClientInitial(otherReg, wireCH)
	if perr != ErrNoEmbeddedSlot || probeSNI != "www.bing.com" {
		t.Fatalf("expected ErrNoEmbeddedSlot + SNI for prober, got err=%v sni=%q", perr, probeSNI)
	}

	// Server Initial roundtrip
	res, err := scrypto.AcceptClientHello(reg, nil, gotCH, scrypto.FlagStreams, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	wireSH, err := WrapQUICServerInitial(res.User, gotDCID, gotSCID, res.ServerHello)
	if err != nil {
		t.Fatal(err)
	}
	gotSH, err := UnwrapQUICServerInitial(entry, dcid[:], wireSH)
	if err != nil {
		t.Fatalf("unwrap server initial failed: %v", err)
	}
	if _, _, err := ch.Finish(gotSH); err != nil {
		t.Fatalf("client finish failed: %v", err)
	}
}

func TestObfsModesRoundtrip(t *testing.T) {
	entry, _ := scrypto.NewUserEntry("", "obfs-secret")
	for _, mode := range []Mode{ModePlain, ModeTLS} {
		msg := make([]byte, scrypto.ClientHelloSize)
		for i := range msg {
			msg[i] = byte(i * 7)
		}
		w1 := WrapObfsHandshake(mode, entry.ObfsAES, msg)
		w2 := WrapObfsHandshake(mode, entry.ObfsAES, msg)
		if bytes.Equal(w1, w2) {
			t.Fatalf("mode %s produced deterministic ciphertext", mode)
		}
		got, err := UnwrapObfsHandshake(mode, entry.ObfsAES, w1)
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("mode %s unwrap failed: %v", mode, err)
		}
	}
}
