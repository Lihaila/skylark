//go:build !with_low_memory

package profile

const (
	LowMemory           = false
	DefaultPaths        = 4
	DefaultConnWindow   = 64 << 20 // 64 MiB
	DefaultStreamWindow = 32 << 20 // 32 MiB (handles 500+ Mbps @ 200ms RTT)
	MaxFECCacheGens     = 256
	MaxFECRecvGens      = 256
	PacketPoolSize      = 2048
)
