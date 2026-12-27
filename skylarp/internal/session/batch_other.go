//go:build !(linux && (amd64 || arm64))

package session

import "net"

const maxSendBatch = 32

func sendBatchUDP(conn net.PacketConn, pkts [][]byte, dst *net.UDPAddr) error {
	var firstErr error
	for _, p := range pkts {
		if _, err := conn.WriteTo(p, dst); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
