# skylarp

**English** | [简体中文](README.zh-CN.md)

[![CI](https://github.com/Lihaila/skylarp/actions/workflows/ci.yml/badge.svg)](https://github.com/Lihaila/skylarp/actions/workflows/ci.yml)

A clean-room, multi-path, loss-resilient UDP tunnel protocol built in pure Go (**zero external dependencies**) for degraded, high-loss, and filtered international network paths — natively integrated into [Skylark](https://github.com/Lihaila/skylark) (`sing-box`).

![skylarp Real-World & Weak-Network Benchmark](docs/images/benchmark-chart.png)

## Why skylarp?

Standard proxy protocols suffer severe throughput collapse and latency stalls on lossy cross-border links (5%–20%+ packet loss, jitter, UDP throttling, or middlebox packet-length drop windows). `skylarp` solves these at the transport layer:

- **Zero-RTT Adaptive Stream FEC ($K=28$ $GF(2^8)$ RLNC)**: Systematic linear network coding for both TCP streams and UDP datagrams with 64-bit word XOR acceleration and async multi-core repair workers. Adds **0% overhead on clean links (`<1.5%` loss)** and recovers packet drops in **0 RTTs** on lossy links without stalling streams; UDP datagrams additionally use targeted HARQ secondary repairs for **100% delivery even at 15% each-way / 27.8% round-trip raw loss**.
- **QUIC-Style 8192-bit `FrameAck` & Per-Path RACK**: Cumulative packet-number watermark plus 8192-bit selective receive bitmap and per-path RACK loss detection (`maxPathSentAt[pathID]`), eliminating cross-path jitter false positives while recovering residual losses in a single RTT.
- **Session-Shared BBRv2 Delivery-Rate Pacer**: Terminates TCP at the tunnel edge into multiplexed reliable streams paced by a drift-corrected, loss-compensated BBRv2 bandwidth estimator that **does not halve throughput on random packet loss** and shares congestion state cleanly across concurrent streams.
- **Pure-Go Linux `sendmmsg(2)` Batching & Multi-Core TX**: Contiguous 32-packet burst striping per path + zero-dependency `sendmmsg(2)` batching (`linux/amd64` & `linux/arm64`), pooled refcounted segment buffers, and lock-free `atomic.Pointer` telemetry caching.
- **Single-Session Multipath UDP Bonding**: Spreads traffic across $N$ independent UDP sockets / port ranges (`ports=55100:55107`) / IPv4+IPv6 endpoints under one logical session, evading per-flow UDP QoS policers and seamlessly migrating across Wi-Fi ↔ 5G handoffs without dropping active connections.
- **QUIC Mimicry & Active-Probe Fallback**: Opens sessions inside RFC 9000/9001 QUIC v1 Initial packets carrying a Chrome HTTP/3 TLS 1.3 ClientHello (configurable SNI) and transports data as QUIC 1-RTT Short Header packets. Unauthenticated prober traffic is transparently relayed to a real HTTP/3 site with RFC 9000 3× anti-amplification and SSRF protection. Also supports `tls` and `plain` zero-fixed-byte obfuscation modes.
- **Post-Quantum Hybrid Handshake**: 1-RTT `X25519 + PSK` establishment with non-blocking background **`ML-KEM-768`** (Go stdlib `crypto/mlkem`) Epoch 1 key upgrade, 16,384-bit multipath sliding replay filter, and constant-time multi-user authentication.
- **Auto PMTU & Drop-Window Shaping**: Probes path MTU and middlebox length-based drop windows, automatically padding affected packets inside the AEAD envelope to empirically proven-good sizes.
- **Mobile & `sing-box` Ready (`with_low_memory`)**: Built-in low-memory profile for iOS 50 MiB Network Extension limits and `ListenPacketFunc` socket injection for Android `VpnService.protect()`.

## Benchmark & Test Results

### 1. Live Trans-Pacific VPS Head-to-Head (50 MB HTTP Downloads)

Measured on a live 2-vCPU AMD EPYC Linux VPS over a high-loss trans-Pacific route (~160 ms base RTT, 8-path QUIC mimicry + `K=28` Adaptive Stream FEC, `ML-KEM-768` PQ active, 18/18 streams 100% intact):

| Workload | Direct TCP (No Proxy) | `tsubasa` (8-port) | `skylarp` (8-path QUIC) | `skylarp` vs `tsubasa` |
| :--- | :---: | :---: | :---: | :---: |
| **1 × 50 MB (Single)** | 2.59 MB/s (20.7 Mbps) | 36.90 MB/s (295.2 Mbps) | **36.51 MB/s (292.1 Mbps)** peak | Parity (TTFB **163 ms** = 1.0 RTT) |
| **2 × 50 MB (Parallel)** | — | 47.89 MB/s (383.1 Mbps) | **46.10 MB/s (368.8 Mbps)** | Parity (2/2 PASS) |
| **4 × 50 MB (Parallel)** | — | 46.82 MB/s (374.6 Mbps) | **53.00 MB/s (424.0 Mbps)** | **+13.2% faster** (4/4 PASS) |
| **8 × 50 MB (Parallel)** | — | 45.95 MB/s (367.6 Mbps) | **52.57 MB/s (420.6 Mbps)** | **+14.4% faster** (8/8 PASS) |
| **VPS Server RAM (RSS)** | — | 277.0 MB (6.9%) | **154.5 MB (3.8%)** | **44% less RAM** |

> Under steady 13–15% trans-Pacific packet loss (where Direct TCP collapses to ~0.48–3.67 MB/s), `skylarp` delivers up to **424 Mbps** (`20×–83×` Direct TCP) with ~21–24% received wire overhead (vs ~35.6–37.3% for `tsubasa`).

### 2. Controlled Bidirectional Weak-Network Matrix

Measured on our bidirectional impairment simulator (QUIC mimicry, 4-path multipath, 512 KiB bidirectional TCP echo + 100 UDP datagrams per scenario):

| Path Profile | One-Way Loss | Raw Round-Trip Loss | Base RTT (+Jitter) | TCP Stream Throughput | UDP Delivery (Raw → FEC+HARQ) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Clean** | 0% | 0.0% | 40 ms (+4 ms) | **147.23 Mbps** (56 ms) | 100.0% → **100.0%** |
| **Moderate** | 5% | 9.8% | 100 ms (+15 ms) | **9.80 Mbps** (855 ms) | 89.0% → **100.0%** |
| **Harsh** | 10% | 19.0% | 140 ms (+25 ms) | **7.62 Mbps** (1100 ms) | 82.0% → **100.0%** |
| **Extreme** | 15% | 27.8% | 160 ms (+30 ms) | **6.56 Mbps** (1278 ms) | 77.0% → **100.0%** |

![skylarp Test Results Terminal](docs/images/test-results-terminal.png)

Additional verified tests:
- **Mid-Stream Wi-Fi ↔ 5G Migration**: 100% intact across `quic`, `tls`, and `plain` modes.
- **Drop-Window Auto-Avoidance**: Automatically detects a `[320..420]` byte drop window (`drop=[261, 480]`) and delivers 10/10 packets cleanly via inside-AEAD padding.
- **Ring-Buffer Boundary & Race Safety**: Full `-race` suite including 8192-bit `FrameAck` and 16,384-bit `ReplayWindow` head-word boundary tests + `-tags with_low_memory` verification.
- **RFC 9001 Appendix A.1 Vectors & Active-Probe Resistance**: Verified exact Initial IV vectors and 0-byte silent drop for unauthenticated non-QUIC probes.
- **`sing-box` v1.14.4 Integration**: End-to-end `inbound` + `outbound` + `experimental/libbox` (`with_low_memory`) passing.

## Quick Start

### 1. Server

```bash
go build -trimpath -ldflags "-s -w" ./cmd/skylarp-server

# Generate a strong random password
PW=$(./skylarp-server -gen-password)

# Print a ready-to-import skylarp:// share link (paste or scan QR in Skylark)
./skylarp-server -listen :55100 -password "$PW" -link YOUR_SERVER_IP:55100 -sni www.bing.com -name MyNode

# Start the server (multi-port range recommended for 8-path multipath bonding)
SKYLARP_PASSWORD="$PW" ./skylarp-server -listen :55100 -extra :55101,:55102,:55103,:55104,:55105,:55106,:55107 -fallback www.bing.com:443
```

### 2. Standalone Client (SOCKS5 + HTTP CONNECT)

```bash
go build -trimpath -ldflags "-s -w" ./cmd/skylarp-cli
./skylarp-cli -link 'skylarp://PASSWORD@YOUR_SERVER_IP:55100?look=quic&sni=www.bing.com&paths=8&ports=55100:55107&fec=1&harq=1#MyNode' -socks 127.0.0.1:10808
```

### 3. Share Link Format

```text
skylarp://PASSWORD@host:port?look=quic&sni=www.bing.com&paths=8&ports=55100:55107&fec=1&harq=1#NodeName
```

### 4. `sing-box` Outbound JSON (Skylark)

```json
{
  "type": "skylarp",
  "tag": "proxy",
  "server": "YOUR_SERVER_IP",
  "server_port": 55100,
  "server_ports": ["55100:55107"],
  "password": "YOUR_PASSWORD",
  "look": "quic",
  "sni": "www.bing.com",
  "paths": 8,
  "fec": { "enabled": true, "harq": true }
}
```

## Running Tests Locally

```bash
go test -v -race ./...
go test -tags with_low_memory ./...
```

See [PROTOCOL.md](PROTOCOL.md) for the complete wire protocol specification.

## License

[GNU GPLv3](COPYING). Copyright (C) 2026 Lihai La LLC. See [LICENSE](LICENSE).

For closed-source commercial integration without GPLv3 copyleft obligations, commercial dual-licensing is available from Lihai La LLC (`support@lihaila.com`).
