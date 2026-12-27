package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"time"
)

const (
	// ClientHelloSize is the exact size of the core ClientHello payload (76 bytes):
	// nonce(16) | cPub(32) | timestamp(8) | flags(4) | authTag(16)
	ClientHelloSize = 76

	// ServerHelloSize is the exact size of the core ServerHello payload (60 bytes):
	// sPub(32) | sealedReply(12B plaintext + 16B GCM tag = 28B)
	ServerHelloSize = 60

	// HandshakeMaxSkew is the maximum allowed clock skew for handshake timestamps.
	HandshakeMaxSkew = 120 * time.Second

	// Capability flags exchanged during handshake.
	FlagFEC     uint32 = 1 << 0
	FlagHARQ    uint32 = 1 << 1
	FlagStreams uint32 = 1 << 2
	FlagPQ      uint32 = 1 << 3
)

var (
	ErrStaleHandshake  = errors.New("skylarp: handshake timestamp out of window")
	ErrReplayHandshake = errors.New("skylarp: replayed handshake key")
	ErrBadHandshake    = errors.New("skylarp: invalid handshake message")
)

// ClientHandshake holds ephemeral client state for a single 1-RTT handshake.
type ClientHandshake struct {
	entry     *UserEntry
	priv      *ecdh.PrivateKey
	pubBytes  [32]byte
	nonce     [16]byte
	timestamp int64
	flags     uint32
}

// NewClientHandshake initializes a client handshake and returns its 76-byte ClientHello payload.
func NewClientHandshake(entry *UserEntry, flags uint32, now time.Time) (*ClientHandshake, []byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ch := &ClientHandshake{
		entry:     entry,
		priv:      priv,
		timestamp: now.Unix(),
		flags:     flags,
	}
	copy(ch.pubBytes[:], priv.PublicKey().Bytes())
	if _, err := io.ReadFull(rand.Reader, ch.nonce[:]); err != nil {
		return nil, nil, err
	}

	buf := make([]byte, ClientHelloSize)
	copy(buf[0:16], ch.nonce[:])
	copy(buf[16:48], ch.pubBytes[:])
	binary.BigEndian.PutUint64(buf[48:56], uint64(ch.timestamp))
	binary.BigEndian.PutUint32(buf[56:60], ch.flags)

	tag, err := computeAuthTag(entry.PSK[:], ch.nonce[:], buf[16:60])
	if err != nil {
		return nil, nil, err
	}
	copy(buf[60:76], tag[:])
	return ch, buf, nil
}

// Finish verifies the 60-byte ServerHello payload and produces the active SessionCipher
// along with negotiated server capability flags.
func (ch *ClientHandshake) Finish(serverHello []byte) (*SessionCipher, uint32, error) {
	if len(serverHello) != ServerHelloSize {
		return nil, 0, ErrBadHandshake
	}
	sPubBytes := serverHello[0:32]
	sealedReply := serverHello[32:60]

	sPub, err := ecdh.X25519().NewPublicKey(sPubBytes)
	if err != nil {
		return nil, 0, ErrBadHandshake
	}

	replyKey, err := deriveReplyKey(ch.entry.PSK[:], ch.pubBytes[:], sPubBytes)
	if err != nil {
		return nil, 0, err
	}
	blk, err := aes.NewCipher(replyKey[:])
	if err != nil {
		return nil, 0, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, 0, err
	}
	plain, err := gcm.Open(nil, ch.nonce[:12], sealedReply, sPubBytes)
	if err != nil || len(plain) != 12 {
		return nil, 0, ErrAuthFailed
	}

	var sessionID [8]byte
	copy(sessionID[:], plain[0:8])
	serverFlags := binary.BigEndian.Uint32(plain[8:12])

	shared, err := ch.priv.ECDH(sPub)
	if err != nil {
		return nil, 0, err
	}
	transcript := computeTranscript(ch.nonce[:], ch.pubBytes[:], ch.timestamp, ch.flags, sPubBytes, sessionID[:])
	master0, err := deriveMaster0(shared, ch.entry.PSK[:], transcript[:])
	if err != nil {
		return nil, 0, err
	}
	sc, err := newSessionCipher(sessionID, true, master0, transcript)
	if err != nil {
		return nil, 0, err
	}
	return sc, serverFlags, nil
}

// ServerAcceptResult holds the authenticated session created by the server.
type ServerAcceptResult struct {
	User        *UserEntry
	SessionID   [8]byte
	ClientFlags uint32
	Cipher      *SessionCipher
	ServerHello []byte // 60-byte core ServerHello
}

// AcceptClientHello validates a 76-byte ClientHello, prevents timestamp/key replays,
// and generates a new SessionCipher + 60-byte ServerHello.
func AcceptClientHello(
	registry *UserRegistry,
	seen *SeenKeyCache,
	clientHello []byte,
	serverFlags uint32,
	now time.Time,
) (*ServerAcceptResult, error) {
	if len(clientHello) != ClientHelloSize {
		return nil, ErrBadHandshake
	}

	nonce := clientHello[0:16]
	cPubBytes := clientHello[16:48]
	ts := int64(binary.BigEndian.Uint64(clientHello[48:56]))
	clientFlags := binary.BigEndian.Uint32(clientHello[56:60])
	authTag := clientHello[60:76]

	// Check timestamp skew
	delta := now.Sub(time.Unix(ts, 0))
	if delta < -HandshakeMaxSkew || delta > HandshakeMaxSkew {
		return nil, ErrStaleHandshake
	}

	// Constant-time multi-user authentication
	user := registry.Authenticate(nonce, clientHello[16:60], authTag)
	if user == nil {
		return nil, ErrAuthFailed
	}

	// Anti-replay on ephemeral client public key (checked AFTER auth so attackers cannot pollute cache!)
	var cPubKey [32]byte
	copy(cPubKey[:], cPubBytes)
	if seen != nil && !seen.Add(cPubKey, now) {
		return nil, ErrReplayHandshake
	}

	cPub, err := ecdh.X25519().NewPublicKey(cPubBytes)
	if err != nil {
		return nil, ErrBadHandshake
	}
	sPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	sPubBytes := sPriv.PublicKey().Bytes()

	var sessionID [8]byte
	if _, err := io.ReadFull(rand.Reader, sessionID[:]); err != nil {
		return nil, err
	}

	shared, err := sPriv.ECDH(cPub)
	if err != nil {
		return nil, err
	}

	transcript := computeTranscript(nonce, cPubBytes, ts, clientFlags, sPubBytes, sessionID[:])
	master0, err := deriveMaster0(shared, user.PSK[:], transcript[:])
	if err != nil {
		return nil, err
	}

	replyKey, err := deriveReplyKey(user.PSK[:], cPubBytes, sPubBytes)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(replyKey[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}

	var plain [12]byte
	copy(plain[0:8], sessionID[:])
	binary.BigEndian.PutUint32(plain[8:12], serverFlags)

	serverHello := make([]byte, ServerHelloSize)
	copy(serverHello[0:32], sPubBytes)
	gcm.Seal(serverHello[32:32], nonce[:12], plain[:], sPubBytes)

	sc, err := newSessionCipher(sessionID, false, master0, transcript)
	if err != nil {
		return nil, err
	}
	return &ServerAcceptResult{
		User:        user,
		SessionID:   sessionID,
		ClientFlags: clientFlags,
		Cipher:      sc,
		ServerHello: serverHello,
	}, nil
}

// PQInitiator manages client-side ML-KEM-768 post-quantum upgrade.
type PQInitiator struct {
	dk *mlkem.DecapsulationKey768
}

func NewPQInitiator() (*PQInitiator, []byte, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	return &PQInitiator{dk: dk}, dk.EncapsulationKey().Bytes(), nil
}

func (p *PQInitiator) Decapsulate(ciphertext []byte) ([]byte, error) {
	return p.dk.Decapsulate(ciphertext)
}

// PQEncapsulate performs server-side ML-KEM-768 encapsulation.
func PQEncapsulate(ekBytes []byte) (sharedSecret, ciphertext []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		return nil, nil, err
	}
	ss, ct := ek.Encapsulate()
	return ss, ct, nil
}

func computeTranscript(nonce, cPub []byte, ts int64, flags uint32, sPub, sessionID []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("skylarp-transcript-v1"))
	h.Write(nonce)
	h.Write(cPub)
	var tmp [12]byte
	binary.BigEndian.PutUint64(tmp[0:8], uint64(ts))
	binary.BigEndian.PutUint32(tmp[8:12], flags)
	h.Write(tmp[:])
	h.Write(sPub)
	h.Write(sessionID)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func deriveMaster0(x25519SS, psk, transcript []byte) ([32]byte, error) {
	var ikm [64]byte
	copy(ikm[0:32], x25519SS)
	copy(ikm[32:64], psk)
	return hkdfExpand32(ikm[:], transcript, "skylarp-master-v1")
}

func deriveReplyKey(psk, cPub, sPub []byte) ([32]byte, error) {
	var salt [64]byte
	copy(salt[0:32], cPub)
	copy(salt[32:64], sPub)
	return hkdfExpand32(psk, salt[:], "skylarp-reply-v1")
}
