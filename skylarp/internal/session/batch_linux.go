//go:build linux && (amd64 || arm64)

package session

import (
	"net"
	"syscall"
	"unsafe"
)

const maxSendBatch = 32

type mmsghdr struct {
	hdr syscall.Msghdr
	len uint32
	_   uint32
}

// sendBatchUDP transmits up to maxSendBatch datagrams to the same destination using a single
// Linux sendmmsg(2) syscall, cutting kernel UDP syscall overhead by up to 16x with zero external deps.
func sendBatchUDP(conn net.PacketConn, pkts [][]byte, dst *net.UDPAddr) error {
	n := len(pkts)
	if n == 0 || conn == nil || dst == nil {
		return nil
	}
	if n == 1 {
		_, err := conn.WriteTo(pkts[0], dst)
		return err
	}
	uc, ok := conn.(*net.UDPConn)
	if !ok {
		return sendBatchFallback(conn, pkts, dst)
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return sendBatchFallback(conn, pkts, dst)
	}

	// Build raw sockaddr matching the socket's address family (IPv4 vs dual-stack IPv6)
	var sa4 syscall.RawSockaddrInet4
	var sa6 syscall.RawSockaddrInet6
	var namePtr *byte
	var nameLen uint32

	useV6 := true
	if local, ok := uc.LocalAddr().(*net.UDPAddr); ok && local != nil && local.IP.To4() != nil {
		useV6 = false
	}
	portBE := uint16(dst.Port>>8) | uint16(dst.Port<<8)

	if !useV6 {
		ip4 := dst.IP.To4()
		if ip4 == nil {
			return sendBatchFallback(conn, pkts, dst)
		}
		sa4.Family = syscall.AF_INET
		sa4.Port = portBE
		copy(sa4.Addr[:], ip4)
		namePtr = (*byte)(unsafe.Pointer(&sa4))
		nameLen = uint32(unsafe.Sizeof(sa4))
	} else {
		ip16 := dst.IP.To16()
		if ip16 == nil {
			return sendBatchFallback(conn, pkts, dst)
		}
		sa6.Family = syscall.AF_INET6
		sa6.Port = portBE
		copy(sa6.Addr[:], ip16)
		namePtr = (*byte)(unsafe.Pointer(&sa6))
		nameLen = uint32(unsafe.Sizeof(sa6))
	}

	var msgs [maxSendBatch]mmsghdr
	var iovs [maxSendBatch]syscall.Iovec

	sent := 0
	for sent < n {
		chunk := n - sent
		if chunk > maxSendBatch {
			chunk = maxSendBatch
		}
		for i := 0; i < chunk; i++ {
			b := pkts[sent+i]
			if len(b) > 0 {
				iovs[i].Base = &b[0]
				iovs[i].Len = uint64(len(b))
			} else {
				iovs[i].Base = nil
				iovs[i].Len = 0
			}
			msgs[i].hdr = syscall.Msghdr{
				Name:    namePtr,
				Namelen: nameLen,
				Iov:     &iovs[i],
				Iovlen:  1,
			}
			msgs[i].len = 0
		}

		var count int
		var sysErr syscall.Errno
		werr := rc.Write(func(fd uintptr) bool {
			r1, _, e1 := syscall.Syscall6(
				sysSendmmsg,
				fd,
				uintptr(unsafe.Pointer(&msgs[0])),
				uintptr(chunk),
				0, 0, 0,
			)
			if e1 == syscall.EAGAIN || e1 == syscall.EWOULDBLOCK {
				return false
			}
			if e1 != 0 {
				sysErr = e1
				return true
			}
			count = int(r1)
			return true
		})
		if werr != nil || sysErr != 0 || count <= 0 {
			// Seamless fallback to standard WriteTo on any kernel/sockaddr mismatch
			return sendBatchFallback(conn, pkts[sent:], dst)
		}
		sent += count
	}
	return nil
}

func sendBatchFallback(conn net.PacketConn, pkts [][]byte, dst *net.UDPAddr) error {
	var firstErr error
	for _, p := range pkts {
		if _, err := conn.WriteTo(p, dst); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
