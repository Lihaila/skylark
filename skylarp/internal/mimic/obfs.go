package mimic

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"

	scrypto "github.com/Lihaila/skylarp/internal/crypto"
)

// Mode defines the wire presentation of skylarp datagrams.
type Mode string

const (
	ModeQUIC  Mode = "quic"
	ModeTLS   Mode = "tls"
	ModePlain Mode = "plain"

	tlsRecordHeaderLen = 5
)

var (
	ErrBadObfsFrame = errors.New("skylarp: invalid obfuscated frame")
)

// WrapObfsHandshake wraps a ClientHello or ServerHello in plain or TLS-record obfuscation.
// Format: [optional 5B TLS header] | salt(16B) | maskedPayload | randomPad(32..140B)
// Every single byte (except optional TLS record header) is uniformly random.
func WrapObfsHandshake(mode Mode, obfsAES cipher.Block, payload []byte) []byte {
	var salt [16]byte
	_, _ = rand.Read(salt[:])

	var rPad [1]byte
	_, _ = rand.Read(rPad[:])
	padLen := 32 + int(rPad[0]%108)

	bodyLen := 16 + 2 + len(payload) + padLen
	hdrLen := 0
	if mode == ModeTLS {
		hdrLen = tlsRecordHeaderLen
	}
	out := make([]byte, hdrLen+bodyLen)
	if mode == ModeTLS {
		out[0] = 0x17
		out[1] = 0x03
		out[2] = 0x03
		binary.BigEndian.PutUint16(out[3:5], uint16(bodyLen))
	}

	body := out[hdrLen:]
	copy(body[0:16], salt[:])
	binary.BigEndian.PutUint16(body[16:18], uint16(len(payload)))
	copy(body[18:18+len(payload)], payload)
	_, _ = rand.Read(body[18+len(payload):])

	xorKeystream(obfsAES, salt, body[16:])
	return out
}

// UnwrapObfsHandshake attempts to unwrap a plain or TLS-record obfuscated handshake packet
// using the given obfsAES block.
func UnwrapObfsHandshake(mode Mode, obfsAES cipher.Block, pkt []byte) ([]byte, error) {
	body := pkt
	if mode == ModeTLS {
		if len(pkt) < tlsRecordHeaderLen+18 || pkt[0] != 0x17 || pkt[1] != 0x03 || pkt[2] != 0x03 {
			return nil, ErrBadObfsFrame
		}
		recLen := int(binary.BigEndian.Uint16(pkt[3:5]))
		if tlsRecordHeaderLen+recLen != len(pkt) {
			return nil, ErrBadObfsFrame
		}
		body = pkt[tlsRecordHeaderLen:]
	}
	if len(body) < 18 {
		return nil, ErrBadObfsFrame
	}
	var salt [16]byte
	copy(salt[:], body[0:16])

	plain := make([]byte, len(body)-16)
	copy(plain, body[16:])
	xorKeystream(obfsAES, salt, plain)

	pLen := int(binary.BigEndian.Uint16(plain[0:2]))
	if pLen == 0 || 2+pLen > len(plain) {
		return nil, ErrBadObfsFrame
	}
	return plain[2 : 2+pLen], nil
}

// WrapDataPacket applies outer wire formatting to a sealed skylarp data packet.
// - ModeQUIC: returns pkt unchanged (it is already a valid RFC 9000/9001 QUIC 1-RTT Short Header).
// - ModePlain: XORs bytes [0:9] with AES-ECB(obfsAES, tag) so zero static bytes exist on the wire.
// - ModeTLS: same header masking + 5-byte TLS Application Data record prefix.
func WrapDataPacket(mode Mode, obfsAES cipher.Block, pkt []byte) []byte {
	if mode == ModeQUIC || len(pkt) < scrypto.EnvelopeOverhead {
		return pkt
	}
	tag := pkt[len(pkt)-scrypto.GCMTagSize:]
	var mask [16]byte
	obfsAES.Encrypt(mask[:], tag)

	if mode == ModePlain {
		for i := 0; i < 9; i++ {
			pkt[i] ^= mask[i]
		}
		return pkt
	}

	// ModeTLS: prepend 5-byte TLS record header
	out := make([]byte, tlsRecordHeaderLen+len(pkt))
	out[0] = 0x17
	out[1] = 0x03
	out[2] = 0x03
	binary.BigEndian.PutUint16(out[3:5], uint16(len(pkt)))
	copy(out[tlsRecordHeaderLen:], pkt)
	for i := 0; i < 9; i++ {
		out[tlsRecordHeaderLen+i] ^= mask[i]
	}
	return out
}

// UnwrapDataPacket strips outer TLS/Plain wire obfuscation in-place (for Plain) or returns the
// inner slice (for TLS) with bytes [0:9] unmasked so SessionID can be extracted.
func UnwrapDataPacket(mode Mode, obfsAES cipher.Block, pkt []byte) ([]byte, error) {
	if mode == ModeQUIC {
		return pkt, nil
	}
	body := pkt
	if mode == ModeTLS {
		if len(pkt) < tlsRecordHeaderLen+scrypto.EnvelopeOverhead ||
			pkt[0] != 0x17 || pkt[1] != 0x03 || pkt[2] != 0x03 {
			return nil, ErrBadObfsFrame
		}
		recLen := int(binary.BigEndian.Uint16(pkt[3:5]))
		if tlsRecordHeaderLen+recLen != len(pkt) {
			return nil, ErrBadObfsFrame
		}
		body = pkt[tlsRecordHeaderLen:]
	}
	if len(body) < scrypto.EnvelopeOverhead {
		return nil, ErrBadObfsFrame
	}
	tag := body[len(body)-scrypto.GCMTagSize:]
	var mask [16]byte
	obfsAES.Encrypt(mask[:], tag)
	for i := 0; i < 9; i++ {
		body[i] ^= mask[i]
	}
	return body, nil
}

func xorKeystream(blk cipher.Block, iv [16]byte, data []byte) {
	var ctr, ks [16]byte
	ctr = iv
	for off := 0; off < len(data); off += 16 {
		blk.Encrypt(ks[:], ctr[:])
		n := 16
		if len(data)-off < n {
			n = len(data) - off
		}
		for i := 0; i < n; i++ {
			data[off+i] ^= ks[i]
		}
		// Increment 128-bit counter (low 64 bits)
		c := binary.BigEndian.Uint64(ctr[8:16]) + 1
		binary.BigEndian.PutUint64(ctr[8:16], c)
	}
}
