# skylarp Wire Protocol Specification (v1)

`skylarp` is a clean-room, multi-path, loss-resilient UDP tunnel protocol built for degraded, high-loss, and filtered international links, designed to integrate natively into Skylark (`sing-box`).

## 1. Layered Packet Architecture

```text
+-------------------------------------------------------------------+
| Outer Mimicry / Obfuscation Layer (mimic)                         |
|  - quic: RFC 9000/9001 Initial (handshake) & 1-RTT Short Header   |
|  - tls:  TLS 1.2 AppData header (17 03 03 len) + masked body      |
|  - plain: fully keystream-masked uniform random bytes             |
+-------------------------------------------------------------------+
| Authenticated Encrypted Envelope (crypto)                         |
|  - Header (AAD, 13B): FirstByte (1B) | SessionID (8B) | PN (4B)   |
|  - AEAD: AES-256-GCM (16B tag), epoch 0 (X25519+PSK) ->           |
|          epoch 1 (+ML-KEM-768 hybrid rekey)                       |
|  - Inner Meta (1B inside AEAD): PathID (4b) | Flags (4b)          |
+-------------------------------------------------------------------+
| Shaper Padding (inside AEAD)                                      |
|  - FramePad (0x00) lifts wire length out of detected drop window  |
+-------------------------------------------------------------------+
| Inner Multiplexed Frames                                          |
|  - 0x01 PING          0x02 PONG          0x03 PATH_STATS          |
|  - 0x04 PROBE_REQ     0x05 PROBE_RESP    0x06 CLOSE               |
|  - 0x07 PQ_INIT       0x08 PQ_RESP                                |
|  - 0x10 STREAM_SYN    0x11 STREAM_SYNACK 0x12 STREAM_DATA         |
|  - 0x13 STREAM_SACK   0x14 STREAM_RST                             |
|  - 0x20 UDP_DATA      0x21 FEC_DATA      0x22 FEC_REPAIR          |
|  - 0x23 HARQ_REQ                                                  |
+-------------------------------------------------------------------+
```

## 2. Share Link Format

```text
skylarp://PASSWORD@host:port?look=quic&sni=www.bing.com&paths=4&fec=1&harq=1&up=50&down=200#NodeName
```
