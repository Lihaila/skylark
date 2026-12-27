package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync/atomic"
)

const (
	// HeaderSize is 1B firstByte + 8B SessionID + 4B PacketNumber.
	HeaderSize = 13
	// GCMTagSize is AES-256-GCM authentication tag size.
	GCMTagSize = 16
	// InnerMetaSize is 1B encrypted pathID/flags inside AEAD.
	InnerMetaSize = 1
	// EnvelopeOverhead is total per-packet crypto overhead (30 bytes).
	EnvelopeOverhead = HeaderSize + InnerMetaSize + GCMTagSize

	// ShortHeaderBase is valid RFC 9000 1-RTT Short Header:
	// HeaderForm=0, FixedBit=1, Spin=0, Reserved=00, KeyPhase=0, PNLen=3 (4 bytes).
	ShortHeaderBase byte = 0x43
	keyPhaseBit     byte = 0x04
)

var (
	ErrPacketTooShort = errors.New("skylarp: packet too short")
	ErrBadHeader      = errors.New("skylarp: invalid packet header")
	ErrAuthFailed     = errors.New("skylarp: aead authentication failed")
	ErrReplay         = errors.New("skylarp: replayed or stale packet")
	ErrEpochNotReady  = errors.New("skylarp: key epoch not ready")
)

type epochKeys struct {
	ready  bool
	txAEAD cipher.AEAD
	rxAEAD cipher.AEAD
	txIV   [12]byte
	rxIV   [12]byte
}

// SessionCipher provides thread-safe, RFC-9001-compatible header-protected AES-256-GCM
// encryption/decryption with seamless Epoch 0 (X25519+PSK) -> Epoch 1 (+ML-KEM-768) rekey.
type SessionCipher struct {
	SessionID  [8]byte
	isClient   bool
	master0    [32]byte
	transcript [32]byte

	txHdrAES cipher.Block
	rxHdrAES cipher.Block

	epochs  [2]atomic.Pointer[epochKeys]
	txEpoch atomic.Uint32

	txSeq    atomic.Uint64
	rxReplay ReplayWindow
}

func newSessionCipher(sessionID [8]byte, isClient bool, master0, transcript [32]byte) (*SessionCipher, error) {
	sc := &SessionCipher{
		SessionID:  sessionID,
		isClient:   isClient,
		master0:    master0,
		transcript: transcript,
	}

	c2sHP, err := hkdfExpand32(master0[:], transcript[:], "skylarp-c2s-hp-v1")
	if err != nil {
		return nil, err
	}
	s2cHP, err := hkdfExpand32(master0[:], transcript[:], "skylarp-s2c-hp-v1")
	if err != nil {
		return nil, err
	}

	var txHPKey, rxHPKey [32]byte
	if isClient {
		txHPKey, rxHPKey = c2sHP, s2cHP
	} else {
		txHPKey, rxHPKey = s2cHP, c2sHP
	}
	sc.txHdrAES, err = aes.NewCipher(txHPKey[:])
	if err != nil {
		return nil, err
	}
	sc.rxHdrAES, err = aes.NewCipher(rxHPKey[:])
	if err != nil {
		return nil, err
	}

	ek0, err := deriveEpochKeys(master0[:], transcript[:], isClient, 0)
	if err != nil {
		return nil, err
	}
	sc.epochs[0].Store(&ek0)
	return sc, nil
}

// InstallPQ installs Epoch 1 post-quantum hybrid keys derived from ML-KEM-768 shared secret.
// If activateTx is true, TX immediately switches to Epoch 1; otherwise TX stays on Epoch 0
// until the peer's first authenticated Epoch 1 packet arrives (preventing key-switch race).
func (sc *SessionCipher) InstallPQ(mlkemSS []byte, activateTx bool) error {
	var ikm [64]byte
	copy(ikm[:32], sc.master0[:])
	if len(mlkemSS) != 32 {
		return errors.New("skylarp: invalid mlkem shared secret length")
	}
	copy(ikm[32:], mlkemSS)
	master1, err := hkdfExpand32(ikm[:], sc.transcript[:], "skylarp-pq-master-v1")
	if err != nil {
		return err
	}
	ek1, err := deriveEpochKeys(master1[:], sc.transcript[:], sc.isClient, 1)
	if err != nil {
		return err
	}
	sc.epochs[1].Store(&ek1)
	if activateTx {
		sc.txEpoch.Store(1)
	}
	return nil
}

// UpgradePQ installs Epoch 1 keys and activates TX immediately.
func (sc *SessionCipher) UpgradePQ(mlkemSS []byte) error {
	return sc.InstallPQ(mlkemSS, true)
}

// IsPQActive reports whether Epoch 1 post-quantum keys are active for transmission.
func (sc *SessionCipher) IsPQActive() bool {
	return sc.txEpoch.Load() == 1
}

// Seal encrypts payload with pathID into dst (reusing capacity if large enough) and applies
// RFC 9001 header protection so the resulting datagram has a valid QUIC 1-RTT Short Header.
func (sc *SessionCipher) Seal(dst, payload []byte, pathID uint8) ([]byte, uint64) {
	seq := sc.txSeq.Add(1)
	epoch := sc.txEpoch.Load() & 1
	ek := sc.epochs[epoch].Load()

	totalLen := HeaderSize + InnerMetaSize + len(payload) + GCMTagSize
	if cap(dst) < totalLen {
		dst = make([]byte, totalLen)
	} else {
		dst = dst[:totalLen]
	}

	// Build unmasked RFC 9000 Short Header (13 bytes)
	first := ShortHeaderBase
	if epoch == 1 {
		first |= keyPhaseBit
	}
	dst[0] = first
	copy(dst[1:9], sc.SessionID[:])
	binary.BigEndian.PutUint32(dst[9:13], uint32(seq))

	// Assemble plaintext in place at dst[13 : 13+1+len(payload)]
	plain := dst[HeaderSize : HeaderSize+InnerMetaSize+len(payload)]
	plain[0] = pathID
	copy(plain[1:], payload)

	var nonce [12]byte
	makeNonce(&nonce, ek.txIV, seq)

	// AEAD seal in-place (dst[13:13] as output prefix overlaps plain safely in Go GCM)
	ek.txAEAD.Seal(dst[HeaderSize:HeaderSize], nonce[:], plain, dst[:HeaderSize])

	// Apply RFC 9001 AES-ECB Header Protection sampled from ciphertext[0:16] == dst[13:29]
	var mask [16]byte
	sc.txHdrAES.Encrypt(mask[:], dst[HeaderSize:HeaderSize+16])
	dst[0] ^= mask[0] & 0x1f
	dst[9] ^= mask[1]
	dst[10] ^= mask[2]
	dst[11] ^= mask[3]
	dst[12] ^= mask[4]

	return dst, seq
}

// Open removes RFC 9001 header protection, decrypts and authenticates packet,
// checks and updates the sliding replay window, and returns (payload, pathID, seq, err).
// Note: packet is unmasked in-place; pass a writable buffer.
func (sc *SessionCipher) Open(dst, packet []byte) ([]byte, uint8, uint64, error) {
	if len(packet) < EnvelopeOverhead {
		return nil, 0, 0, ErrPacketTooShort
	}
	// Validate fixed bits: Form=0, FixedBit=1 -> (packet[0] & 0xC0) == 0x40
	if (packet[0] & 0xC0) != 0x40 {
		return nil, 0, 0, ErrBadHeader
	}

	// Remove RFC 9001 Header Protection
	var mask [16]byte
	sc.rxHdrAES.Encrypt(mask[:], packet[HeaderSize:HeaderSize+16])
	var hdr [HeaderSize]byte
	copy(hdr[:], packet[:HeaderSize])
	hdr[0] ^= mask[0] & 0x1f
	hdr[9] ^= mask[1]
	hdr[10] ^= mask[2]
	hdr[11] ^= mask[3]
	hdr[12] ^= mask[4]

	// Check PNLen == 3 (4 bytes) and reserved bits == 0
	if (hdr[0] & 0x1b) != 0x03 {
		return nil, 0, 0, ErrBadHeader
	}

	epoch := (hdr[0] & keyPhaseBit) >> 2
	ek := sc.epochs[epoch].Load()
	if ek == nil || !ek.ready {
		return nil, 0, 0, ErrEpochNotReady
	}

	truncPN := binary.BigEndian.Uint32(hdr[9:13])
	seq := reconstructPN32(sc.rxReplay.MaxSeq(), truncPN)

	var nonce [12]byte
	makeNonce(&nonce, ek.rxIV, seq)

	plain, err := ek.rxAEAD.Open(dst[:0], nonce[:], packet[HeaderSize:], hdr[:])
	if err != nil {
		return nil, 0, 0, ErrAuthFailed
	}
	if len(plain) < InnerMetaSize {
		return nil, 0, 0, ErrPacketTooShort
	}

	// Replay check MUST occur after AEAD verification succeeds
	if !sc.rxReplay.Accept(seq) {
		return nil, 0, 0, ErrReplay
	}

	// If peer already upgraded to Epoch 1 and our Epoch 1 keys are installed, promote TX to Epoch 1.
	if epoch == 1 && sc.txEpoch.Load() == 0 {
		sc.txEpoch.Store(1)
	}

	pathID := plain[0]
	return plain[1:], pathID, seq, nil
}

// ExtractSessionID returns the 8-byte SessionID (QUIC DCID) from an un-obfuscated packet.
func ExtractSessionID(packet []byte) ([8]byte, bool) {
	var id [8]byte
	if len(packet) < EnvelopeOverhead {
		return id, false
	}
	copy(id[:], packet[1:9])
	return id, true
}

func deriveEpochKeys(master, transcript []byte, isClient bool, epoch byte) (epochKeys, error) {
	var ek epochKeys
	suffix := "0"
	if epoch == 1 {
		suffix = "1"
	}
	c2sKey, err := hkdfExpand32(master, transcript, "skylarp-c2s-key-e"+suffix)
	if err != nil {
		return ek, err
	}
	s2cKey, err := hkdfExpand32(master, transcript, "skylarp-s2c-key-e"+suffix)
	if err != nil {
		return ek, err
	}
	c2sIV, err := hkdfExpand12(master, transcript, "skylarp-c2s-iv-e"+suffix)
	if err != nil {
		return ek, err
	}
	s2cIV, err := hkdfExpand12(master, transcript, "skylarp-s2c-iv-e"+suffix)
	if err != nil {
		return ek, err
	}

	var txKey, rxKey [32]byte
	if isClient {
		txKey, rxKey = c2sKey, s2cKey
		ek.txIV, ek.rxIV = c2sIV, s2cIV
	} else {
		txKey, rxKey = s2cKey, c2sKey
		ek.txIV, ek.rxIV = s2cIV, c2sIV
	}

	txBlk, err := aes.NewCipher(txKey[:])
	if err != nil {
		return ek, err
	}
	rxBlk, err := aes.NewCipher(rxKey[:])
	if err != nil {
		return ek, err
	}
	ek.txAEAD, err = cipher.NewGCM(txBlk)
	if err != nil {
		return ek, err
	}
	ek.rxAEAD, err = cipher.NewGCM(rxBlk)
	if err != nil {
		return ek, err
	}
	ek.ready = true
	return ek, nil
}

func makeNonce(dst *[12]byte, iv [12]byte, seq uint64) {
	*dst = iv
	dst[6] ^= byte(seq >> 40)
	dst[7] ^= byte(seq >> 32)
	dst[8] ^= byte(seq >> 24)
	dst[9] ^= byte(seq >> 16)
	dst[10] ^= byte(seq >> 8)
	dst[11] ^= byte(seq)
}

// reconstructPN32 implements RFC 9000 Appendix A.3 for 32-bit truncated packet numbers.
func reconstructPN32(largest uint64, trunc uint32) uint64 {
	expected := largest + 1
	const win uint64 = 1 << 32
	const half uint64 = 1 << 31
	candidate := (expected &^ (win - 1)) | uint64(trunc)
	if candidate+half <= expected && candidate < (1<<48)-win {
		return candidate + win
	}
	if candidate > expected+half && candidate >= win {
		return candidate - win
	}
	return candidate
}

func hkdfExpand32(secret, salt []byte, info string) ([32]byte, error) {
	var out [32]byte
	key, err := hkdf.Key(sha256.New, secret, salt, info, 32)
	if err != nil {
		return out, err
	}
	copy(out[:], key)
	return out, nil
}

func hkdfExpand12(secret, salt []byte, info string) ([12]byte, error) {
	var out [12]byte
	key, err := hkdf.Key(sha256.New, secret, salt, info, 12)
	if err != nil {
		return out, err
	}
	copy(out[:], key)
	return out, nil
}
