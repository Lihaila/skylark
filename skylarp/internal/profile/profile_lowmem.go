//go:build with_low_memory

package profile

const (
	LowMemory           = true
	DefaultPaths        = 2
	DefaultConnWindow   = 4 << 20 // 4 MiB (iOS NetworkExtension 50 MiB limit)
	DefaultStreamWindow = 1 << 20 // 1 MiB
	MaxFECCacheGens     = 16
	MaxFECRecvGens      = 16
	PacketPoolSize      = 2048
)
