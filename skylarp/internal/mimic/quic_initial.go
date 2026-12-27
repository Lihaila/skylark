package mimic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"

	scrypto "github.com/Lihaila/skylarp/internal/crypto"
)

// RFC 9001 Section 5.2 QUIC v1 Initial Salt.
var quicV1InitialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
	0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
	0xcc, 0xbb, 0x7f, 0x0a,
}

const (
	quicV1Version       uint32 = 0x00000001
	quicMinInitialSize         = 1200
	tlsExtSkylarpSlot   uint16 = 0x0033 // key_share extension carries realistic X25519 + hidden payload
	tlsExtSNI           uint16 = 0x0000
	tlsExtALPN          uint16 = 0x0010
	tlsExtSuppVersions  uint16 = 0x002b
	tlsExtSuppGroups    uint16 = 0x000a
	tlsExtSigAlgs       uint16 = 0x000d
	tlsExtQUICParams    uint16 = 0x0039
	tlsExtPadding       uint16 = 0x0015
	tlsHiddenGroupID    uint16 = 0x11ec // X25519MLKEM768 codepoint (looks like Chrome PQ key share!)
)

var (
	ErrNotQUICInitial = errors.New("skylarp: not a QUIC v1 Initial packet")
	ErrQUICDecrypt    = errors.New("skylarp: QUIC Initial decrypt failed")
	ErrNoEmbeddedSlot = errors.New("skylarp: no skylarp payload in QUIC Initial")
)

type quicInitialKeys struct {
	aead cipher.AEAD
	iv   [12]byte
	hp   cipher.Block
}

// deriveQUICInitialKeys implements RFC 9001 Section 5.2 & Appendix A.
func deriveQUICInitialKeys(dcid []byte, isClient bool) (*quicInitialKeys, error) {
	initialSecret, err := hkdf.Extract(sha256.New, dcid, quicV1InitialSalt)
	if err != nil {
		return nil, err
	}
	label := "server in"
	if isClient {
		label = "client in"
	}
	secret, err := tls13ExpandLabel(initialSecret, label, 32)
	if err != nil {
		return nil, err
	}
	key, err := tls13ExpandLabel(secret, "quic key", 16)
	if err != nil {
		return nil, err
	}
	iv, err := tls13ExpandLabel(secret, "quic iv", 12)
	if err != nil {
		return nil, err
	}
	hpKey, err := tls13ExpandLabel(secret, "quic hp", 16)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	hpBlk, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, err
	}
	k := &quicInitialKeys{aead: aead, hp: hpBlk}
	copy(k.iv[:], iv)
	return k, nil
}

func tls13ExpandLabel(secret []byte, label string, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 2+1+len(fullLabel)+1)
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, 0)
	return hkdf.Expand(sha256.New, secret, string(info), length)
}

// WrapQUICClientInitial wraps a 76-byte skylarp ClientHello inside a valid RFC 9000/9001
// QUIC v1 Initial packet carrying a realistic Chrome HTTP/3 TLS 1.3 ClientHello with SNI.
// Returns (wirePacket, dcid, scid, err).
func WrapQUICClientInitial(entry *scrypto.UserEntry, sni string, clientHello []byte) ([]byte, [8]byte, [8]byte, error) {
	var dcid, scid [8]byte
	if len(clientHello) != scrypto.ClientHelloSize {
		return nil, dcid, scid, scrypto.ErrBadHandshake
	}
	if _, err := io.ReadFull(rand.Reader, dcid[:]); err != nil {
		return nil, dcid, scid, err
	}
	if _, err := io.ReadFull(rand.Reader, scid[:]); err != nil {
		return nil, dcid, scid, err
	}
	if sni == "" {
		sni = "www.bing.com"
	}

	// Encrypt the 76-byte ClientHello with a keystream derived from PSK + DCID
	// so the embedded bytes are indistinguishable from a random ML-KEM key share.
	maskedCH, err := maskHandshakePayload(entry.PSK[:], dcid[:], clientHello, true)
	if err != nil {
		return nil, dcid, scid, err
	}

	tlsMsg := buildChromeHTTP3ClientHello(sni, maskedCH)

	// Build QUIC CRYPTO frame: type=0x06, offset=0x00, length(varint), tlsMsg
	cryptoFrame := make([]byte, 0, 1+1+2+len(tlsMsg))
	cryptoFrame = append(cryptoFrame, 0x06, 0x00)
	cryptoFrame = appendVarInt(cryptoFrame, uint64(len(tlsMsg)))
	cryptoFrame = append(cryptoFrame, tlsMsg...)

	// Pad to random size in [1200, 1280] (RFC 9000 requires >= 1200 bytes)
	var rByte [1]byte
	_, _ = rand.Read(rByte[:])
	targetSize := quicMinInitialSize + int(rByte[0]%80)

	pkt, err := sealQUICInitial(dcid[:], scid[:], 0, cryptoFrame, targetSize, true)
	if err != nil {
		return nil, dcid, scid, err
	}
	return pkt, dcid, scid, nil
}

// UnwrapQUICClientInitial decrypts an RFC 9001 QUIC v1 Initial packet, extracts the SNI and
// tries to authenticate the embedded skylarp ClientHello against the UserRegistry.
// Returns (clientHello, matchedUser, dcid, scid, sni, err).
// If the packet is a valid QUIC Initial from a prober (no valid skylarp payload), returns
// ErrNoEmbeddedSlot along with the parsed sni so the server can transparently relay it!
func UnwrapQUICClientInitial(registry *scrypto.UserRegistry, pkt []byte) ([]byte, *scrypto.UserEntry, []byte, []byte, string, error) {
	dcid, scid, payload, err := openQUICInitial(pkt, true)
	if err != nil {
		return nil, nil, dcid, scid, "", err
	}
	tlsMsg, ok := extractCryptoFrame(payload)
	if !ok {
		return nil, nil, dcid, scid, "", ErrNoEmbeddedSlot
	}
	sni, hiddenBlob := parseClientHelloSNIAndSlot(tlsMsg)
	if len(hiddenBlob) < scrypto.ClientHelloSize {
		return nil, nil, dcid, scid, sni, ErrNoEmbeddedSlot
	}

	rawSlot := hiddenBlob[:scrypto.ClientHelloSize]
	for _, user := range registry.Snapshot() {
		unmasked, err := maskHandshakePayload(user.PSK[:], dcid, rawSlot, true)
		if err != nil {
			continue
		}
		// Quick authenticate check using the user's PSK
		if matched := registry.Authenticate(unmasked[0:16], unmasked[16:60], unmasked[60:76]); matched != nil && matched.ID == user.ID {
			return unmasked, matched, dcid, scid, sni, nil
		}
	}
	return nil, nil, dcid, scid, sni, ErrNoEmbeddedSlot
}

// WrapQUICServerInitial wraps a 60-byte skylarp ServerHello inside a valid RFC 9001
// QUIC v1 Server Initial packet carrying a realistic TLS 1.3 ServerHello.
func WrapQUICServerInitial(entry *scrypto.UserEntry, clientDCID, clientSCID, serverHello []byte) ([]byte, error) {
	if len(serverHello) != scrypto.ServerHelloSize {
		return nil, scrypto.ErrBadHandshake
	}
	maskedSH, err := maskHandshakePayload(entry.PSK[:], clientDCID, serverHello, false)
	if err != nil {
		return nil, err
	}
	tlsMsg := buildTLS13ServerHello(maskedSH)

	cryptoFrame := make([]byte, 0, 1+1+2+len(tlsMsg)+4)
	// Include an ACK frame for client PN 0 (type=0x02, largest=0, delay=0, rangeCount=0, firstRange=0)
	cryptoFrame = append(cryptoFrame, 0x02, 0x00, 0x00, 0x00, 0x00)
	cryptoFrame = append(cryptoFrame, 0x06, 0x00)
	cryptoFrame = appendVarInt(cryptoFrame, uint64(len(tlsMsg)))
	cryptoFrame = append(cryptoFrame, tlsMsg...)

	// Server Initial swaps DCID/SCID: dst = clientSCID, src = clientDCID
	return sealQUICInitial(clientSCID, clientDCID, 0, cryptoFrame, 0, false)
}

// UnwrapQUICServerInitial decrypts a server QUIC Initial packet and extracts the 60-byte ServerHello.
func UnwrapQUICServerInitial(entry *scrypto.UserEntry, clientDCID, pkt []byte) ([]byte, error) {
	// Note: RFC 9001 derives server Initial keys from the CLIENT'S original DCID!
	_, _, payload, err := openQUICInitialWithKeyDCID(pkt, clientDCID, false)
	if err != nil {
		return nil, err
	}
	tlsMsg, ok := extractCryptoFrame(payload)
	if !ok {
		return nil, ErrNoEmbeddedSlot
	}
	hiddenBlob := parseServerHelloSlot(tlsMsg)
	if len(hiddenBlob) < scrypto.ServerHelloSize {
		return nil, ErrNoEmbeddedSlot
	}
	return maskHandshakePayload(entry.PSK[:], clientDCID, hiddenBlob[:scrypto.ServerHelloSize], false)
}

// IsQUICLongHeader reports whether a raw UDP datagram starts with a QUIC v1 Long Header.
func IsQUICLongHeader(pkt []byte) bool {
	if len(pkt) < 7 {
		return false
	}
	if (pkt[0] & 0xC0) != 0xC0 {
		return false
	}
	ver := binary.BigEndian.Uint32(pkt[1:5])
	return ver == quicV1Version
}

func sealQUICInitial(dcid, scid []byte, pn uint32, payload []byte, minTotalSize int, isClient bool) ([]byte, error) {
	// Server Initial uses client's original DCID (which is passed as scid when isClient==false).
	keyDCID := dcid
	if !isClient {
		keyDCID = scid
	}
	keys, err := deriveQUICInitialKeys(keyDCID, isClient)
	if err != nil {
		return nil, err
	}

	// Calculate header prefix length before Length varint:
	// 1 (first) + 4 (ver) + 1 (dcidLen) + len(dcid) + 1 (scidLen) + len(scid) + 1 (tokenLen=0)
	prefixLen := 8 + len(dcid) + len(scid)
	// 4-byte PN + payload + 16-byte tag
	plainLen := len(payload)
	if minTotalSize > 0 {
		// Reserve 2 bytes for varint length
		needed := minTotalSize - (prefixLen + 2 + 4 + 16)
		if needed > plainLen {
			padded := make([]byte, needed)
			copy(padded, payload)
			// QUIC PADDING frame is 0x00 (already zeroed)
			payload = padded
			plainLen = needed
		}
	}

	remLen := uint64(4 + plainLen + 16)
	hdr := make([]byte, 0, prefixLen+2+4)
	hdr = append(hdr, 0xC3) // Long header, Fixed=1, Initial(00), Reserved=00, PNLen=3 (4 bytes)
	hdr = binary.BigEndian.AppendUint32(hdr, quicV1Version)
	hdr = append(hdr, byte(len(dcid)))
	hdr = append(hdr, dcid...)
	hdr = append(hdr, byte(len(scid)))
	hdr = append(hdr, scid...)
	hdr = append(hdr, 0x00) // token len = 0
	hdr = appendVarInt(hdr, remLen)
	pnOffset := len(hdr)
	hdr = binary.BigEndian.AppendUint32(hdr, pn)

	var nonce [12]byte
	nonce = keys.iv
	nonce[8] ^= byte(pn >> 24)
	nonce[9] ^= byte(pn >> 16)
	nonce[10] ^= byte(pn >> 8)
	nonce[11] ^= byte(pn)

	out := make([]byte, len(hdr), len(hdr)+plainLen+16)
	copy(out, hdr)
	out = keys.aead.Seal(out, nonce[:], payload, hdr)

	// RFC 9001 Header Protection: sample starts at pnOffset + 4
	sample := out[pnOffset+4 : pnOffset+20]
	var mask [16]byte
	keys.hp.Encrypt(mask[:], sample)
	out[0] ^= mask[0] & 0x0f
	out[pnOffset] ^= mask[1]
	out[pnOffset+1] ^= mask[2]
	out[pnOffset+2] ^= mask[3]
	out[pnOffset+3] ^= mask[4]

	return out, nil
}

func openQUICInitial(pkt []byte, isClient bool) ([]byte, []byte, []byte, error) {
	dcid, _, err := peekQUICInitialIDs(pkt)
	if err != nil {
		return nil, nil, nil, err
	}
	return openQUICInitialWithKeyDCID(pkt, dcid, isClient)
}

func peekQUICInitialIDs(pkt []byte) ([]byte, []byte, error) {
	if len(pkt) < 20 || (pkt[0]&0xF0) != 0xC0 {
		return nil, nil, ErrNotQUICInitial
	}
	ver := binary.BigEndian.Uint32(pkt[1:5])
	if ver != quicV1Version {
		return nil, nil, ErrNotQUICInitial
	}
	off := 5
	dcidLen := int(pkt[off])
	off++
	if dcidLen > 20 || off+dcidLen >= len(pkt) {
		return nil, nil, ErrNotQUICInitial
	}
	dcid := append([]byte(nil), pkt[off:off+dcidLen]...)
	off += dcidLen
	scidLen := int(pkt[off])
	off++
	if scidLen > 20 || off+scidLen > len(pkt) {
		return nil, nil, ErrNotQUICInitial
	}
	scid := append([]byte(nil), pkt[off:off+scidLen]...)
	return dcid, scid, nil
}

func openQUICInitialWithKeyDCID(pkt []byte, keyDCID []byte, isClient bool) ([]byte, []byte, []byte, error) {
	if len(pkt) < 32 || (pkt[0]&0xF0) != 0xC0 {
		return nil, nil, nil, ErrNotQUICInitial
	}
	ver := binary.BigEndian.Uint32(pkt[1:5])
	if ver != quicV1Version {
		return nil, nil, nil, ErrNotQUICInitial
	}
	off := 5
	dcidLen := int(pkt[off])
	off++
	if dcidLen > 20 || off+dcidLen >= len(pkt) {
		return nil, nil, nil, ErrNotQUICInitial
	}
	dcid := append([]byte(nil), pkt[off:off+dcidLen]...)
	off += dcidLen
	scidLen := int(pkt[off])
	off++
	if scidLen > 20 || off+scidLen >= len(pkt) {
		return nil, nil, nil, ErrNotQUICInitial
	}
	scid := append([]byte(nil), pkt[off:off+scidLen]...)
	off += scidLen

	tokenLen, n := readVarInt(pkt[off:])
	if n == 0 || uint64(off+n)+tokenLen >= uint64(len(pkt)) {
		return dcid, scid, nil, ErrNotQUICInitial
	}
	off += n + int(tokenLen)

	remLen, n := readVarInt(pkt[off:])
	if n == 0 || remLen < 20 || uint64(off+n)+remLen > uint64(len(pkt)) {
		return dcid, scid, nil, ErrNotQUICInitial
	}
	off += n
	pnOffset := off
	endOffset := pnOffset + int(remLen)

	if pnOffset+20 > endOffset {
		return dcid, scid, nil, ErrNotQUICInitial
	}

	keys, err := deriveQUICInitialKeys(keyDCID, isClient)
	if err != nil {
		return dcid, scid, nil, err
	}

	var mask [16]byte
	keys.hp.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])
	first := pkt[0] ^ (mask[0] & 0x0f)
	pnLen := int(first&0x03) + 1
	if pnOffset+pnLen+16 > endOffset {
		return dcid, scid, nil, ErrQUICDecrypt
	}

	hdr := make([]byte, pnOffset+pnLen)
	copy(hdr, pkt[:pnOffset+pnLen])
	hdr[0] = first
	var pn uint32
	for i := 0; i < pnLen; i++ {
		hdr[pnOffset+i] ^= mask[1+i]
		pn = (pn << 8) | uint32(hdr[pnOffset+i])
	}

	var nonce [12]byte
	nonce = keys.iv
	nonce[8] ^= byte(pn >> 24)
	nonce[9] ^= byte(pn >> 16)
	nonce[10] ^= byte(pn >> 8)
	nonce[11] ^= byte(pn)

	plain, err := keys.aead.Open(nil, nonce[:], pkt[pnOffset+pnLen:endOffset], hdr)
	if err != nil {
		return dcid, scid, nil, ErrQUICDecrypt
	}
	return dcid, scid, plain, nil
}

func maskHandshakePayload(psk, dcid, data []byte, isClient bool) ([]byte, error) {
	info := "skylarp-quic-sh-mask-v1"
	if isClient {
		info = "skylarp-quic-ch-mask-v1"
	}
	ks, err := hkdf.Key(sha256.New, psk, dcid, info, len(data))
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	for i := range data {
		out[i] = data[i] ^ ks[i]
	}
	return out, nil
}

// buildChromeHTTP3ClientHello builds a realistic Chrome TLS 1.3 ClientHello for HTTP/3
// with SNI, ALPN "h3", supported_versions, and a key_share extension carrying maskedCH.
func buildChromeHTTP3ClientHello(sni string, maskedCH []byte) []byte {
	var randomBytes [32]byte
	_, _ = rand.Read(randomBytes[:])

	var exts []byte
	// 1. SNI extension (0x0000)
	if len(sni) > 0 {
		sniBody := make([]byte, 0, 5+len(sni))
		sniBody = binary.BigEndian.AppendUint16(sniBody, uint16(3+len(sni)))
		sniBody = append(sniBody, 0x00) // host_name
		sniBody = binary.BigEndian.AppendUint16(sniBody, uint16(len(sni)))
		sniBody = append(sniBody, sni...)
		exts = appendTLSExt(exts, tlsExtSNI, sniBody)
	}
	// 2. supported_versions (TLS 1.3)
	exts = appendTLSExt(exts, tlsExtSuppVersions, []byte{0x02, 0x03, 0x04})
	// 3. ALPN: h3
	exts = appendTLSExt(exts, tlsExtALPN, []byte{0x00, 0x03, 0x02, 'h', '3'})
	// 4. supported_groups: X25519MLKEM768, X25519, secp256r1
	exts = appendTLSExt(exts, tlsExtSuppGroups, []byte{0x00, 0x06, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17})
	// 5. signature_algorithms
	exts = appendTLSExt(exts, tlsExtSigAlgs, []byte{0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03})
	// 6. key_share: X25519 (32B random) + X25519MLKEM768 slot carrying maskedCH + random tail
	var fakeX25519 [32]byte
	_, _ = rand.Read(fakeX25519[:])
	ksEntries := make([]byte, 0, 4+32+4+len(maskedCH)+32)
	ksEntries = binary.BigEndian.AppendUint16(ksEntries, 0x001d)
	ksEntries = binary.BigEndian.AppendUint16(ksEntries, 32)
	ksEntries = append(ksEntries, fakeX25519[:]...)
	ksEntries = binary.BigEndian.AppendUint16(ksEntries, tlsHiddenGroupID)
	ksEntries = binary.BigEndian.AppendUint16(ksEntries, uint16(len(maskedCH)))
	ksEntries = append(ksEntries, maskedCH...)

	ksBody := make([]byte, 0, 2+len(ksEntries))
	ksBody = binary.BigEndian.AppendUint16(ksBody, uint16(len(ksEntries)))
	ksBody = append(ksBody, ksEntries...)
	exts = appendTLSExt(exts, tlsExtSkylarpSlot, ksBody)

	// 7. QUIC transport parameters (minimal realistic parameters)
	qt := []byte{
		0x01, 0x02, 0x75, 0x30, // max_idle_timeout = 30000
		0x04, 0x04, 0x80, 0x10, 0x00, 0x00, // initial_max_data = 1MiB
		0x08, 0x01, 0x64, // initial_max_streams_bidi = 100
	}
	exts = appendTLSExt(exts, tlsExtQUICParams, qt)

	// Assemble ClientHello body
	body := make([]byte, 0, 128+len(exts))
	body = append(body, 0x03, 0x03) // legacy_version TLS 1.2
	body = append(body, randomBytes[:]...)
	body = append(body, 0x00) // legacy_session_id len = 0 (RFC 9001 Section 8.4)
	// Cipher suites: TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256
	body = append(body, 0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03)
	body = append(body, 0x01, 0x00) // legacy_compression_methods = [null]
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	// TLS Handshake wrapper: type=0x01 (ClientHello) + uint24 length
	msg := make([]byte, 4+len(body))
	msg[0] = 0x01
	msg[1] = byte(len(body) >> 16)
	msg[2] = byte(len(body) >> 8)
	msg[3] = byte(len(body))
	copy(msg[4:], body)
	return msg
}

func buildTLS13ServerHello(maskedSH []byte) []byte {
	var randomBytes [32]byte
	_, _ = rand.Read(randomBytes[:])

	var exts []byte
	exts = appendTLSExt(exts, tlsExtSuppVersions, []byte{0x03, 0x04})
	ksBody := make([]byte, 0, 4+len(maskedSH))
	ksBody = binary.BigEndian.AppendUint16(ksBody, tlsHiddenGroupID)
	ksBody = binary.BigEndian.AppendUint16(ksBody, uint16(len(maskedSH)))
	ksBody = append(ksBody, maskedSH...)
	exts = appendTLSExt(exts, tlsExtSkylarpSlot, ksBody)

	body := make([]byte, 0, 64+len(exts))
	body = append(body, 0x03, 0x03)
	body = append(body, randomBytes[:]...)
	body = append(body, 0x00)       // legacy_session_id_echo len = 0
	body = append(body, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
	body = append(body, 0x00)       // compression = null
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	msg := make([]byte, 4+len(body))
	msg[0] = 0x02 // ServerHello
	msg[1] = byte(len(body) >> 16)
	msg[2] = byte(len(body) >> 8)
	msg[3] = byte(len(body))
	copy(msg[4:], body)
	return msg
}

func appendTLSExt(dst []byte, extType uint16, body []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, extType)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(body)))
	return append(dst, body...)
}

func extractCryptoFrame(payload []byte) ([]byte, bool) {
	i := 0
	for i < len(payload) {
		ft := payload[i]
		i++
		switch ft {
		case 0x00: // PADDING
			continue
		case 0x01: // PING
			continue
		case 0x02, 0x03: // ACK
			// Skip largest, delay, rangeCount, firstRange + ranges
			_, n1 := readVarInt(payload[i:])
			if n1 == 0 {
				return nil, false
			}
			i += n1
			_, n2 := readVarInt(payload[i:])
			if n2 == 0 {
				return nil, false
			}
			i += n2
			rc, n3 := readVarInt(payload[i:])
			if n3 == 0 {
				return nil, false
			}
			i += n3
			_, n4 := readVarInt(payload[i:])
			if n4 == 0 {
				return nil, false
			}
			i += n4
			for r := uint64(0); r < rc; r++ {
				_, g := readVarInt(payload[i:])
				if g == 0 {
					return nil, false
				}
				i += g
				_, l := readVarInt(payload[i:])
				if l == 0 {
					return nil, false
				}
				i += l
			}
			if ft == 0x03 {
				for k := 0; k < 3; k++ {
					_, e := readVarInt(payload[i:])
					if e == 0 {
						return nil, false
					}
					i += e
				}
			}
		case 0x06: // CRYPTO
			_, n1 := readVarInt(payload[i:])
			if n1 == 0 {
				return nil, false
			}
			i += n1
			ln, n2 := readVarInt(payload[i:])
			if n2 == 0 || uint64(i+n2)+ln > uint64(len(payload)) {
				return nil, false
			}
			i += n2
			return payload[i : i+int(ln)], true
		default:
			return nil, false
		}
	}
	return nil, false
}

func parseClientHelloSNIAndSlot(tlsMsg []byte) (sni string, slot []byte) {
	if len(tlsMsg) < 42 || tlsMsg[0] != 0x01 {
		return "", nil
	}
	msgLen := int(tlsMsg[1])<<16 | int(tlsMsg[2])<<8 | int(tlsMsg[3])
	if 4+msgLen > len(tlsMsg) {
		return "", nil
	}
	b := tlsMsg[4 : 4+msgLen]
	off := 2 + 32 // version + random
	if off >= len(b) {
		return "", nil
	}
	sessLen := int(b[off])
	off += 1 + sessLen
	if off+2 > len(b) {
		return "", nil
	}
	csLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2 + csLen
	if off >= len(b) {
		return "", nil
	}
	compLen := int(b[off])
	off += 1 + compLen
	if off+2 > len(b) {
		return "", nil
	}
	extsLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if off+extsLen > len(b) {
		return "", nil
	}
	exts := b[off : off+extsLen]
	for len(exts) >= 4 {
		et := binary.BigEndian.Uint16(exts[0:2])
		el := int(binary.BigEndian.Uint16(exts[2:4]))
		if 4+el > len(exts) {
			break
		}
		eb := exts[4 : 4+el]
		exts = exts[4+el:]

		switch et {
		case tlsExtSNI:
			if len(eb) >= 5 && eb[2] == 0x00 {
				nl := int(binary.BigEndian.Uint16(eb[3:5]))
				if 5+nl <= len(eb) {
					sni = string(eb[5 : 5+nl])
				}
			}
		case tlsExtSkylarpSlot:
			if len(eb) >= 2 {
				kl := int(binary.BigEndian.Uint16(eb[0:2]))
				if 2+kl <= len(eb) {
					kentries := eb[2 : 2+kl]
					for len(kentries) >= 4 {
						gid := binary.BigEndian.Uint16(kentries[0:2])
						gl := int(binary.BigEndian.Uint16(kentries[2:4]))
						if 4+gl > len(kentries) {
							break
						}
						if gid == tlsHiddenGroupID {
							slot = kentries[4 : 4+gl]
						}
						kentries = kentries[4+gl:]
					}
				}
			}
		}
	}
	return sni, slot
}

func parseServerHelloSlot(tlsMsg []byte) []byte {
	if len(tlsMsg) < 42 || tlsMsg[0] != 0x02 {
		return nil
	}
	msgLen := int(tlsMsg[1])<<16 | int(tlsMsg[2])<<8 | int(tlsMsg[3])
	if 4+msgLen > len(tlsMsg) {
		return nil
	}
	b := tlsMsg[4 : 4+msgLen]
	off := 2 + 32
	if off >= len(b) {
		return nil
	}
	sessLen := int(b[off])
	off += 1 + sessLen + 2 + 1 // cipher suite (2) + compression (1)
	if off+2 > len(b) {
		return nil
	}
	extsLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if off+extsLen > len(b) {
		return nil
	}
	exts := b[off : off+extsLen]
	for len(exts) >= 4 {
		et := binary.BigEndian.Uint16(exts[0:2])
		el := int(binary.BigEndian.Uint16(exts[2:4]))
		if 4+el > len(exts) {
			break
		}
		eb := exts[4 : 4+el]
		exts = exts[4+el:]
		if et == tlsExtSkylarpSlot && len(eb) >= 4 {
			gid := binary.BigEndian.Uint16(eb[0:2])
			gl := int(binary.BigEndian.Uint16(eb[2:4]))
			if gid == tlsHiddenGroupID && 4+gl <= len(eb) {
				return eb[4 : 4+gl]
			}
		}
	}
	return nil
}

func appendVarInt(dst []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(dst, byte(v))
	case v < 1<<14:
		return append(dst, byte(0x40|(v>>8)), byte(v))
	case v < 1<<30:
		return binary.BigEndian.AppendUint32(dst, uint32(0x80000000|v))
	default:
		return binary.BigEndian.AppendUint64(dst, 0xC000000000000000|v)
	}
}

func readVarInt(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	prefix := b[0] >> 6
	n := 1 << prefix
	if len(b) < n {
		return 0, 0
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, n
}
