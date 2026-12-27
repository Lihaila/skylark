package frame

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	TypePad        byte = 0x00
	TypePing       byte = 0x01
	TypePong       byte = 0x02
	TypePathStats  byte = 0x03
	TypeProbeReq   byte = 0x04
	TypeProbeResp  byte = 0x05
	TypeClose      byte = 0x06
	TypePQInit     byte = 0x07
	TypePQResp     byte = 0x08
	TypeAck        byte = 0x09

	TypeStreamSYN    byte = 0x10
	TypeStreamSYNACK byte = 0x11
	TypeStreamDATA   byte = 0x12
	TypeStreamSACK   byte = 0x13
	TypeStreamRST    byte = 0x14

	TypeUDPData   byte = 0x20
	TypeFECData   byte = 0x21
	TypeFECRepair byte = 0x22
	TypeHARQReq   byte = 0x23
)

const (
	AddrIPv4   byte = 0x01
	AddrDomain byte = 0x03
	AddrIPv6   byte = 0x04

	StreamFlagFIN byte = 0x01
)

var (
	ErrTruncatedFrame = errors.New("skylarp: truncated frame")
	ErrUnknownFrame   = errors.New("skylarp: unknown frame type")
	ErrInvalidAddr    = errors.New("skylarp: invalid address")
)

// Addr represents a proxy target address (IPv4, IPv6, or domain name + port).
type Addr struct {
	Host string
	Port uint16
}

func AppendAddr(dst []byte, addr Addr) []byte {
	if ip, err := netip.ParseAddr(addr.Host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			b4 := ip.As4()
			dst = append(dst, AddrIPv4)
			dst = append(dst, b4[:]...)
			return binary.BigEndian.AppendUint16(dst, addr.Port)
		}
		b16 := ip.As16()
		dst = append(dst, AddrIPv6)
		dst = append(dst, b16[:]...)
		return binary.BigEndian.AppendUint16(dst, addr.Port)
	}
	hostBytes := []byte(addr.Host)
	if len(hostBytes) > 255 {
		hostBytes = hostBytes[:255]
	}
	dst = append(dst, AddrDomain, byte(len(hostBytes)))
	dst = append(dst, hostBytes...)
	return binary.BigEndian.AppendUint16(dst, addr.Port)
}

func ParseAddr(b []byte) (Addr, int, error) {
	if len(b) < 1 {
		return Addr{}, 0, ErrTruncatedFrame
	}
	switch b[0] {
	case AddrIPv4:
		if len(b) < 1+4+2 {
			return Addr{}, 0, ErrTruncatedFrame
		}
		ip := netip.AddrFrom4([4]byte(b[1:5]))
		port := binary.BigEndian.Uint16(b[5:7])
		return Addr{Host: ip.String(), Port: port}, 7, nil
	case AddrIPv6:
		if len(b) < 1+16+2 {
			return Addr{}, 0, ErrTruncatedFrame
		}
		ip := netip.AddrFrom16([16]byte(b[1:17]))
		port := binary.BigEndian.Uint16(b[17:19])
		return Addr{Host: ip.String(), Port: port}, 19, nil
	case AddrDomain:
		if len(b) < 2 {
			return Addr{}, 0, ErrTruncatedFrame
		}
		n := int(b[1])
		if len(b) < 2+n+2 {
			return Addr{}, 0, ErrTruncatedFrame
		}
		host := string(b[2 : 2+n])
		port := binary.BigEndian.Uint16(b[2+n : 4+n])
		return Addr{Host: host, Port: port}, 4 + n, nil
	default:
		return Addr{}, 0, ErrInvalidAddr
	}
}

// SACKRange represents an inclusive-exclusive received byte range [Start, End).
type SACKRange struct {
	Start uint64
	End   uint64
}

// PathStatEntry holds receiver-side per-path loss telemetry.
type PathStatEntry struct {
	PathID   uint8
	RxPkts   uint32
	LostPkts uint32
	LossQ16  uint16 // loss rate * 65535
}

func AppendPad(dst []byte, padBytes int) []byte {
	if padBytes <= 0 {
		return dst
	}
	if padBytes > 1500 {
		padBytes = 1500
	}
	dst = append(dst, TypePad)
	dst = binary.BigEndian.AppendUint16(dst, uint16(padBytes))
	start := len(dst)
	dst = append(dst, make([]byte, padBytes)...)
	_, _ = rand.Read(dst[start:])
	return dst
}

func AppendPing(dst []byte, tsNano int64, pathID uint8) []byte {
	dst = append(dst, TypePing)
	dst = binary.BigEndian.AppendUint64(dst, uint64(tsNano))
	return append(dst, pathID)
}

func AppendPong(dst []byte, echoTsNano int64, rxPathID uint8, rxLossQ16 uint16) []byte {
	dst = append(dst, TypePong)
	dst = binary.BigEndian.AppendUint64(dst, uint64(echoTsNano))
	dst = append(dst, rxPathID)
	return binary.BigEndian.AppendUint16(dst, rxLossQ16)
}

func AppendPathStats(dst []byte, stats []PathStatEntry) []byte {
	if len(stats) > 16 {
		stats = stats[:16]
	}
	dst = append(dst, TypePathStats, byte(len(stats)))
	for _, s := range stats {
		dst = append(dst, s.PathID)
		dst = binary.BigEndian.AppendUint32(dst, s.RxPkts)
		dst = binary.BigEndian.AppendUint32(dst, s.LostPkts)
		dst = binary.BigEndian.AppendUint16(dst, s.LossQ16)
	}
	return dst
}

func AppendProbeReq(dst []byte, probeID uint32, wireLen uint16, padLen int) []byte {
	dst = append(dst, TypeProbeReq)
	dst = binary.BigEndian.AppendUint32(dst, probeID)
	dst = binary.BigEndian.AppendUint16(dst, wireLen)
	dst = binary.BigEndian.AppendUint16(dst, uint16(padLen))
	if padLen > 0 {
		start := len(dst)
		dst = append(dst, make([]byte, padLen)...)
		_, _ = rand.Read(dst[start:])
	}
	return dst
}

func AppendProbeResp(dst []byte, probeID uint32, wireLen uint16) []byte {
	dst = append(dst, TypeProbeResp)
	dst = binary.BigEndian.AppendUint32(dst, probeID)
	return binary.BigEndian.AppendUint16(dst, wireLen)
}

func AppendAck(dst []byte, cumSeq, largestSeq uint64, words []uint64) []byte {
	if len(words) > 128 {
		words = words[:128]
	}
	dst = append(dst, TypeAck)
	dst = binary.BigEndian.AppendUint64(dst, cumSeq)
	dst = binary.BigEndian.AppendUint64(dst, largestSeq)
	dst = append(dst, byte(len(words)))
	for _, w := range words {
		dst = binary.BigEndian.AppendUint64(dst, w)
	}
	return dst
}

func AppendClose(dst []byte, code uint16) []byte {
	dst = append(dst, TypeClose)
	return binary.BigEndian.AppendUint16(dst, code)
}

func AppendPQChunk(dst []byte, frameType byte, seq, total uint8, chunk []byte) []byte {
	dst = append(dst, frameType, seq, total)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(chunk)))
	return append(dst, chunk...)
}

func AppendStreamSYN(dst []byte, streamID uint32, addr Addr) []byte {
	dst = append(dst, TypeStreamSYN)
	dst = binary.BigEndian.AppendUint32(dst, streamID)
	return AppendAddr(dst, addr)
}

func AppendStreamSYNACK(dst []byte, streamID uint32, status uint8) []byte {
	dst = append(dst, TypeStreamSYNACK)
	dst = binary.BigEndian.AppendUint32(dst, streamID)
	return append(dst, status)
}

func AppendStreamDATA(dst []byte, streamID uint32, offset uint64, fin bool, data []byte) []byte {
	dst = append(dst, TypeStreamDATA)
	dst = binary.BigEndian.AppendUint32(dst, streamID)
	dst = binary.BigEndian.AppendUint64(dst, offset)
	var fl byte
	if fin {
		fl |= StreamFlagFIN
	}
	dst = append(dst, fl)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(data)))
	return append(dst, data...)
}

func AppendStreamSACK(dst []byte, streamID uint32, cumAck uint64, window uint32, ranges []SACKRange) []byte {
	if len(ranges) > 64 {
		ranges = ranges[:64]
	}
	dst = append(dst, TypeStreamSACK)
	dst = binary.BigEndian.AppendUint32(dst, streamID)
	dst = binary.BigEndian.AppendUint64(dst, cumAck)
	dst = binary.BigEndian.AppendUint32(dst, window)
	dst = append(dst, byte(len(ranges)))
	for _, r := range ranges {
		dst = binary.BigEndian.AppendUint64(dst, r.Start)
		dst = binary.BigEndian.AppendUint64(dst, r.End)
	}
	return dst
}

func AppendStreamRST(dst []byte, streamID uint32, code uint16) []byte {
	dst = append(dst, TypeStreamRST)
	dst = binary.BigEndian.AppendUint32(dst, streamID)
	return binary.BigEndian.AppendUint16(dst, code)
}

func AppendUDPData(dst []byte, assocID uint32, addr Addr, payload []byte) []byte {
	dst = append(dst, TypeUDPData)
	dst = binary.BigEndian.AppendUint32(dst, assocID)
	dst = AppendAddr(dst, addr)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(payload)))
	return append(dst, payload...)
}

func AppendFECData(dst []byte, genID uint32, idx uint8, payload []byte) []byte {
	dst = append(dst, TypeFECData)
	dst = binary.BigEndian.AppendUint32(dst, genID)
	dst = append(dst, idx)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(payload)))
	return append(dst, payload...)
}

func AppendFECRepair(dst []byte, genID uint32, k, repairIdx uint8, seed uint16, coded []byte) []byte {
	dst = append(dst, TypeFECRepair)
	dst = binary.BigEndian.AppendUint32(dst, genID)
	dst = append(dst, k, repairIdx)
	dst = binary.BigEndian.AppendUint16(dst, seed)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(coded)))
	return append(dst, coded...)
}

func AppendHARQReq(dst []byte, genID uint32, deficit uint8) []byte {
	dst = append(dst, TypeHARQReq)
	dst = binary.BigEndian.AppendUint32(dst, genID)
	return append(dst, deficit)
}

// Visitor receives parsed frames from a coalesced datagram payload.
type Visitor interface {
	OnPing(tsNano int64, pathID uint8)
	OnPong(echoTsNano int64, rxPathID uint8, rxLossQ16 uint16)
	OnPathStats(stats []PathStatEntry)
	OnProbeReq(probeID uint32, wireLen uint16)
	OnProbeResp(probeID uint32, wireLen uint16)
	OnClose(code uint16)
	OnPQInit(seq, total uint8, chunk []byte)
	OnPQResp(seq, total uint8, chunk []byte)
	OnAck(cumSeq, largestSeq uint64, words []uint64)
	OnStreamSYN(streamID uint32, addr Addr)
	OnStreamSYNACK(streamID uint32, status uint8)
	OnStreamDATA(streamID uint32, offset uint64, fin bool, data []byte)
	OnStreamSACK(streamID uint32, cumAck uint64, window uint32, ranges []SACKRange)
	OnStreamRST(streamID uint32, code uint16)
	OnUDPData(assocID uint32, addr Addr, data []byte)
	OnFECData(genID uint32, idx uint8, payload []byte)
	OnFECRepair(genID uint32, k, repairIdx uint8, seed uint16, coded []byte)
	OnHARQReq(genID uint32, deficit uint8)
}

// Walk parses all frames inside a decrypted datagram payload safely (no panics on malformed input).
func Walk(b []byte, v Visitor) error {
	for len(b) > 0 {
		ft := b[0]
		b = b[1:]
		switch ft {
		case TypePad:
			if len(b) < 2 {
				return ErrTruncatedFrame
			}
			n := int(binary.BigEndian.Uint16(b[0:2]))
			if len(b) < 2+n {
				return ErrTruncatedFrame
			}
			b = b[2+n:]

		case TypePing:
			if len(b) < 9 {
				return ErrTruncatedFrame
			}
			ts := int64(binary.BigEndian.Uint64(b[0:8]))
			pid := b[8]
			b = b[9:]
			v.OnPing(ts, pid)

		case TypePong:
			if len(b) < 11 {
				return ErrTruncatedFrame
			}
			ts := int64(binary.BigEndian.Uint64(b[0:8]))
			pid := b[8]
			loss := binary.BigEndian.Uint16(b[9:11])
			b = b[11:]
			v.OnPong(ts, pid, loss)

		case TypePathStats:
			if len(b) < 1 {
				return ErrTruncatedFrame
			}
			cnt := int(b[0])
			b = b[1:]
			if len(b) < cnt*11 {
				return ErrTruncatedFrame
			}
			var entries [16]PathStatEntry
			if cnt > 16 {
				return ErrTruncatedFrame
			}
			for i := 0; i < cnt; i++ {
				entries[i] = PathStatEntry{
					PathID:   b[0],
					RxPkts:   binary.BigEndian.Uint32(b[1:5]),
					LostPkts: binary.BigEndian.Uint32(b[5:9]),
					LossQ16:  binary.BigEndian.Uint16(b[9:11]),
				}
				b = b[11:]
			}
			v.OnPathStats(entries[:cnt])

		case TypeProbeReq:
			if len(b) < 8 {
				return ErrTruncatedFrame
			}
			pid := binary.BigEndian.Uint32(b[0:4])
			wlen := binary.BigEndian.Uint16(b[4:6])
			plen := int(binary.BigEndian.Uint16(b[6:8]))
			if len(b) < 8+plen {
				return ErrTruncatedFrame
			}
			b = b[8+plen:]
			v.OnProbeReq(pid, wlen)

		case TypeProbeResp:
			if len(b) < 6 {
				return ErrTruncatedFrame
			}
			pid := binary.BigEndian.Uint32(b[0:4])
			wlen := binary.BigEndian.Uint16(b[4:6])
			b = b[6:]
			v.OnProbeResp(pid, wlen)

		case TypeClose:
			if len(b) < 2 {
				return ErrTruncatedFrame
			}
			code := binary.BigEndian.Uint16(b[0:2])
			b = b[2:]
			v.OnClose(code)

		case TypePQInit, TypePQResp:
			if len(b) < 4 {
				return ErrTruncatedFrame
			}
			seq, tot := b[0], b[1]
			ln := int(binary.BigEndian.Uint16(b[2:4]))
			if len(b) < 4+ln {
				return ErrTruncatedFrame
			}
			chunk := b[4 : 4+ln]
			b = b[4+ln:]
			if ft == TypePQInit {
				v.OnPQInit(seq, tot, chunk)
			} else {
				v.OnPQResp(seq, tot, chunk)
			}

		case TypeAck:
			if len(b) < 17 {
				return ErrTruncatedFrame
			}
			cumSeq := binary.BigEndian.Uint64(b[0:8])
			largest := binary.BigEndian.Uint64(b[8:16])
			wc := int(b[16])
			b = b[17:]
			if wc > 128 || len(b) < wc*8 {
				return ErrTruncatedFrame
			}
			var words [128]uint64
			for i := 0; i < wc; i++ {
				words[i] = binary.BigEndian.Uint64(b[0:8])
				b = b[8:]
			}
			v.OnAck(cumSeq, largest, words[:wc])

		case TypeStreamSYN:
			if len(b) < 5 {
				return ErrTruncatedFrame
			}
			sid := binary.BigEndian.Uint32(b[0:4])
			addr, n, err := ParseAddr(b[4:])
			if err != nil {
				return err
			}
			b = b[4+n:]
			v.OnStreamSYN(sid, addr)

		case TypeStreamSYNACK:
			if len(b) < 5 {
				return ErrTruncatedFrame
			}
			sid := binary.BigEndian.Uint32(b[0:4])
			st := b[4]
			b = b[5:]
			v.OnStreamSYNACK(sid, st)

		case TypeStreamDATA:
			if len(b) < 15 {
				return ErrTruncatedFrame
			}
			sid := binary.BigEndian.Uint32(b[0:4])
			off := binary.BigEndian.Uint64(b[4:12])
			fin := (b[12] & StreamFlagFIN) != 0
			ln := int(binary.BigEndian.Uint16(b[13:15]))
			if len(b) < 15+ln {
				return ErrTruncatedFrame
			}
			data := b[15 : 15+ln]
			b = b[15+ln:]
			v.OnStreamDATA(sid, off, fin, data)

		case TypeStreamSACK:
			if len(b) < 17 {
				return ErrTruncatedFrame
			}
			sid := binary.BigEndian.Uint32(b[0:4])
			cum := binary.BigEndian.Uint64(b[4:12])
			win := binary.BigEndian.Uint32(b[12:16])
			rc := int(b[16])
			b = b[17:]
			if rc > 64 || len(b) < rc*16 {
				return ErrTruncatedFrame
			}
			var ranges [64]SACKRange
			for i := 0; i < rc; i++ {
				ranges[i] = SACKRange{
					Start: binary.BigEndian.Uint64(b[0:8]),
					End:   binary.BigEndian.Uint64(b[8:16]),
				}
				b = b[16:]
			}
			v.OnStreamSACK(sid, cum, win, ranges[:rc])

		case TypeStreamRST:
			if len(b) < 6 {
				return ErrTruncatedFrame
			}
			sid := binary.BigEndian.Uint32(b[0:4])
			code := binary.BigEndian.Uint16(b[4:6])
			b = b[6:]
			v.OnStreamRST(sid, code)

		case TypeUDPData:
			if len(b) < 5 {
				return ErrTruncatedFrame
			}
			aid := binary.BigEndian.Uint32(b[0:4])
			addr, n, err := ParseAddr(b[4:])
			if err != nil {
				return err
			}
			b = b[4+n:]
			if len(b) < 2 {
				return ErrTruncatedFrame
			}
			ln := int(binary.BigEndian.Uint16(b[0:2]))
			if len(b) < 2+ln {
				return ErrTruncatedFrame
			}
			data := b[2 : 2+ln]
			b = b[2+ln:]
			v.OnUDPData(aid, addr, data)

		case TypeFECData:
			if len(b) < 7 {
				return ErrTruncatedFrame
			}
			gid := binary.BigEndian.Uint32(b[0:4])
			idx := b[4]
			ln := int(binary.BigEndian.Uint16(b[5:7]))
			if len(b) < 7+ln {
				return ErrTruncatedFrame
			}
			payload := b[7 : 7+ln]
			b = b[7+ln:]
			v.OnFECData(gid, idx, payload)

		case TypeFECRepair:
			if len(b) < 10 {
				return ErrTruncatedFrame
			}
			gid := binary.BigEndian.Uint32(b[0:4])
			k := b[4]
			ridx := b[5]
			seed := binary.BigEndian.Uint16(b[6:8])
			ln := int(binary.BigEndian.Uint16(b[8:10]))
			if len(b) < 10+ln {
				return ErrTruncatedFrame
			}
			coded := b[10 : 10+ln]
			b = b[10+ln:]
			v.OnFECRepair(gid, k, ridx, seed, coded)

		case TypeHARQReq:
			if len(b) < 5 {
				return ErrTruncatedFrame
			}
			gid := binary.BigEndian.Uint32(b[0:4])
			def := b[4]
			b = b[5:]
			v.OnHARQReq(gid, def)

		default:
			return ErrUnknownFrame
		}
	}
	return nil
}
