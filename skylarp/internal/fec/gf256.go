package fec

import "unsafe"

// GF(2^8) arithmetic with primitive polynomial 0x11d (x^8 + x^4 + x^3 + x^2 + 1).

var (
	mulTable [256][256]byte
	invTable [256]byte
)

func init() {
	for a := 0; a < 256; a++ {
		for b := 0; b < 256; b++ {
			mulTable[a][b] = gfMulSlow(byte(a), byte(b))
		}
	}
	invTable[0] = 0
	for a := 1; a < 256; a++ {
		for b := 1; b < 256; b++ {
			if mulTable[a][b] == 1 {
				invTable[a] = byte(b)
				break
			}
		}
	}
}

func gfMulSlow(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		if (b & 1) != 0 {
			p ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0x1d
		}
		b >>= 1
	}
	return p
}

// gfMulAdd computes dst[i] ^= coeff * src[i] over GF(2^8) with 8-way loop unrolling.
func gfMulAdd(dst, src []byte, coeff byte) {
	if coeff == 0 {
		return
	}
	n := len(src)
	if len(dst) < n {
		n = len(dst)
	}
	if coeff == 1 {
		// Fast 64-bit word XOR (32 bytes per loop iteration, ~8x faster than byte-by-byte!)
		i := 0
		if n >= 32 {
			d64 := unsafe.Slice((*uint64)(unsafe.Pointer(&dst[0])), n/8)
			s64 := unsafe.Slice((*uint64)(unsafe.Pointer(&src[0])), n/8)
			w := 0
			for ; w+3 < len(d64); w += 4 {
				d64[w] ^= s64[w]
				d64[w+1] ^= s64[w+1]
				d64[w+2] ^= s64[w+2]
				d64[w+3] ^= s64[w+3]
			}
			for ; w < len(d64); w++ {
				d64[w] ^= s64[w]
			}
			i = len(d64) * 8
		}
		for ; i < n; i++ {
			dst[i] ^= src[i]
		}
		return
	}
	tbl := &mulTable[coeff]
	i := 0
	for ; i+7 < n; i += 8 {
		dst[i] ^= tbl[src[i]]
		dst[i+1] ^= tbl[src[i+1]]
		dst[i+2] ^= tbl[src[i+2]]
		dst[i+3] ^= tbl[src[i+3]]
		dst[i+4] ^= tbl[src[i+4]]
		dst[i+5] ^= tbl[src[i+5]]
		dst[i+6] ^= tbl[src[i+6]]
		dst[i+7] ^= tbl[src[i+7]]
	}
	for ; i < n; i++ {
		dst[i] ^= tbl[src[i]]
	}
}

// gfScale computes dst[i] = coeff * dst[i] over GF(2^8).
func gfScale(dst []byte, coeff byte) {
	if coeff == 1 {
		return
	}
	if coeff == 0 {
		clear(dst)
		return
	}
	tbl := &mulTable[coeff]
	i := 0
	n := len(dst)
	for ; i+7 < n; i += 8 {
		dst[i] = tbl[dst[i]]
		dst[i+1] = tbl[dst[i+1]]
		dst[i+2] = tbl[dst[i+2]]
		dst[i+3] = tbl[dst[i+3]]
		dst[i+4] = tbl[dst[i+4]]
		dst[i+5] = tbl[dst[i+5]]
		dst[i+6] = tbl[dst[i+6]]
		dst[i+7] = tbl[dst[i+7]]
	}
	for ; i < n; i++ {
		dst[i] = tbl[dst[i]]
	}
}

// deriveCoeffs deterministically generates k non-zero GF(2^8) coefficients for a repair packet.
// Uses Cauchy-inspired mixing for repairIdx == 0 (all-1 XOR parity, fastest!) and splitmix64
// for higher repair indices so linear independence probability exceeds 99.6% per symbol.
func deriveCoeffs(dst []byte, genID uint32, repairIdx uint8, seed uint16, k int) []byte {
	if cap(dst) < k {
		dst = make([]byte, k)
	} else {
		dst = dst[:k]
	}
	if repairIdx == 0 && seed == 0 {
		for i := 0; i < k; i++ {
			dst[i] = 1
		}
		return dst
	}
	state := (uint64(genID) << 32) | (uint64(seed) << 16) | (uint64(repairIdx) << 8) | uint64(k)
	state ^= 0x9e3779b97f4a7c15
	for i := 0; i < k; i++ {
		state += 0x9e3779b97f4a7c15
		z := state
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		z = z ^ (z >> 31)
		c := byte(z & 0xff)
		if c == 0 {
			c = byte((z>>8)&0xfe) | 1
		}
		dst[i] = c
	}
	return dst
}
