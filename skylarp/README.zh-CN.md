# skylarp

[English](README.md) | **简体中文**

[![CI](https://github.com/Lihaila/skylarp/actions/workflows/ci.yml/badge.svg)](https://github.com/Lihaila/skylarp/actions/workflows/ci.yml)

专为高丢包、高抖动及受限跨国网络环境打造的 **Clean-room 自研多路径抗丢包 UDP 隧道协议**。100% 纯 Go 标准库实现（**零外部第三方依赖**），已原生集成进 [Skylark](https://github.com/Lihaila/skylark)（`sing-box` 内核，覆盖 Android / iOS / macOS / Windows / Linux 全平台）。

![skylarp 真实跨国 VPS 与弱网基准测试](docs/images/benchmark-chart.png)

## 核心特性

传统代理协议在跨国劣化链路（5%–20%+ 丢包、高抖动、单流 UDP 限速或中间盒特定包长静默丢弃）上极易出现吞吐雪崩与卡顿，`skylarp` 从传输层彻底解决这些痛点：

- **零 RTT 自适应流级 FEC（$K=28$ $GF(2^8)$ RLNC）**：对 TCP 流与 UDP 数据报同时支持系统性线性网络编码，内置 64 位字宽 XOR 加速与异步多核编码池。干净链路（`<1.5%` 丢包）**0% 额外开销**；高丢包链路在 **0 RTT 内直接修复丢包**、消除流阻塞；UDP 数据报额外配合 HARQ 精准补包，在 **单向 15% / 往返 27.8% 极端丢包下仍保持 100% 交付**。
- **QUIC 风格 8192-bit `FrameAck` + 按路径 RACK 丢包检测**：累计包号水位线 + 8192 位选择性确认位图，结合逐路径 RACK 水位线（`maxPathSentAt[pathID]`），消除多路径抖动误判并在 1 个 RTT 内完成残余丢包选择性重传。
- **会话共享 BBRv2 交付速率起搏器（Pacer）**：在隧道边缘终结 TCP，采用带漂移补偿与丢包补偿的 BBRv2 带宽估计器，**不因随机链路丢包腰斩吞吐**，并在多条并发流间共享拥塞窗口。
- **纯 Go Linux `sendmmsg(2)` 批量发包与多核 TX**：每路径连续 32 包突发条带化调度 + 零依赖 Linux `sendmmsg(2)` 系统调用批处理（支持 `amd64` / `arm64`）、对象池零分配分段复用，以及基于 `atomic.Pointer` 的 O(1) 无锁遥测快照。
- **单会话多路径 UDP 绑定（Multipath）**：单一逻辑会话同时调度 $N$ 条独立 UDP Socket（支持多端口范围 `ports=55100:55107` 与 IPv4/IPv6 双栈），规避运营商单五元组 UDP QoS 限速；支持手机 **Wi-Fi ↔ 5G 切网无感连接迁移**，不断开活跃连接。
- **QUIC 拟态与主动探测透明回落**：建连首包封装为合规 RFC 9000/9001 QUIC v1 Initial（内嵌模拟 Chrome HTTP/3 的 TLS 1.3 ClientHello 与可配置 SNI），数据包采用 QUIC 1-RTT Short Header 格式；非认证探测流量透明回落至真实 HTTP/3 站点（严格遵守 RFC 9000 3× 防放大限制并拦截内网 SSRF）。同时支持 `tls` 与 `plain` 零固定字节混淆模式。
- **后量子混合加密握手**：1-RTT `X25519 + PSK` 建连即用，后台无阻塞升级 **`ML-KEM-768`**（Go 标准库 `crypto/mlkem`）Epoch 1 会话密钥；16,384-bit 多路径滑动防重放窗口，支持多用户常量时间鉴权。
- **PMTU 与 Drop-Window 自动整形**：自动探测链路 MTU 与中间盒静默丢包的特定包长区间，命中区间的包在 AEAD 密文内部自动填充至实测可靠包长，彻底规避长度黑洞。
- **移动端与 `sing-box` 深度适配**：支持 `with_low_memory` 构建标签严格控制内存占用（适配 iOS 50 MiB Network Extension 红线），并通过 `ListenPacketFunc` 无缝对接 Android `VpnService.protect()`。

## 真实跨国 VPS 对比与弱网实测

### 1. 真实跨国 VPS 端到端实测（50 MB HTTP 下载）

实测环境：2 核 AMD EPYC Linux VPS，跨太平洋高丢包真实公网链路（基础 RTT ~160 ms，8 路 QUIC 拟态 + `K=28` 自适应流级 FEC，`ML-KEM-768` 后量子开启，18/18 条流 100% 完整完成）：

| 测试负载 | 直连 TCP（无代理） | `tsubasa`（8 端口） | `skylarp`（8 路 QUIC） | `skylarp` 对比 `tsubasa` |
| :--- | :---: | :---: | :---: | :---: |
| **单流 1 × 50 MB** | 2.59 MB/s (20.7 Mbps) | 36.90 MB/s (295.2 Mbps) | **36.51 MB/s (292.1 Mbps)** 峰值 | 持平（TTFB **163 ms** = 1.0 RTT） |
| **并发 2 × 50 MB** | — | 47.89 MB/s (383.1 Mbps) | **46.10 MB/s (368.8 Mbps)** | 持平（2/2 通过） |
| **并发 4 × 50 MB** | — | 46.82 MB/s (374.6 Mbps) | **53.00 MB/s (424.0 Mbps)** | **快 +13.2%**（4/4 通过） |
| **并发 8 × 50 MB** | — | 45.95 MB/s (367.6 Mbps) | **52.57 MB/s (420.6 Mbps)** | **快 +14.4%**（8/8 通过） |
| **VPS 服务端内存 (RSS)** | — | 277.0 MB (6.9%) | **154.5 MB (3.8%)** | **内存省 44%** |

> 在持续 13–15% 跨国丢包下（直连 TCP 跌至 ~0.48–3.67 MB/s），`skylarp` 实测可达 **424 Mbps**（直连 TCP 的 **20×–83×**），接收端协议开销仅 ~21–24%（对比 `tsubasa` 的 ~35.6–37.3%）。

### 2. 可控双向弱网仿真矩阵

在可控双向劣化仿真链路下实测（QUIC 拟态 + 4 路多路径，每档运行 512 KiB 双向 TCP 回环与 100 个 UDP 数据报）：

| 链路场景 | 单向丢包率 | 往返原始丢包率 | 基础 RTT（+抖动） | TCP 流吞吐（512 KiB 回环） | UDP 交付率（原始 → FEC+HARQ） |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **干净链路** | 0% | 0.0% | 40 ms (+4 ms) | **147.23 Mbps** (56 ms) | 100.0% → **100.0%** |
| **中度劣化** | 5% | 9.8% | 100 ms (+15 ms) | **9.80 Mbps** (855 ms) | 89.0% → **100.0%** |
| **重度跨国弱网** | 10% | 19.0% | 140 ms (+25 ms) | **7.62 Mbps** (1100 ms) | 82.0% → **100.0%** |
| **极端劣化链路** | 15% | 27.8% | 160 ms (+30 ms) | **6.56 Mbps** (1278 ms) | 77.0% → **100.0%** |

![skylarp 终端测试与实测完整输出](docs/images/test-results-terminal.png)

其他已通过验证的专项测试：
- **传输中 Wi-Fi ↔ 5G 切网迁移**：`quic`、`tls`、`plain` 三种模式全量通过，连接不中断、数据 100% 完整。
- **Drop-Window 自动规避**：在中间盒强制静默丢弃 `[320..420]` 字节数据包的环境下，自动校准识别出 `[261, 480]` 规避区间并完成 10/10 包无损交付。
- **环形位图边界与并发安全**：全量 `-race` 竞态检测通过（含 8192-bit `FrameAck` 与 16,384-bit `ReplayWindow` 头字边界单元测试），`-tags with_low_memory` 全部通过。
- **RFC 9001 Appendix A.1 标准向量 & 主动探测防护**：精确匹配官方测试向量，非法非 QUIC 探测包静默回 0 字节。
- **`sing-box` v1.14.4 全链路集成**：`inbound` + `outbound` 端到端通过，`experimental/libbox`（含 `with_low_memory`）编译通过。

## 快速开始

### 1. 部署服务端

```bash
go build -trimpath -ldflags "-s -w" ./cmd/skylarp-server

# 生成高强度随机密码
PW=$(./skylarp-server -gen-password)

# 打印可直接导入 Skylark 的 skylarp:// 分享链接
./skylarp-server -listen :55100 -password "$PW" -link 你的服务器IP:55100 -sni www.bing.com -name MyNode

# 启动服务端（推荐开启多端口区间以配合 8 路多路径并发）
SKYLARP_PASSWORD="$PW" ./skylarp-server -listen :55100 -extra :55101,:55102,:55103,:55104,:55105,:55106,:55107 -fallback www.bing.com:443
```

### 2. 独立命令行客户端（SOCKS5 + HTTP CONNECT）

```bash
go build -trimpath -ldflags "-s -w" ./cmd/skylarp-cli
./skylarp-cli -link 'skylarp://PASSWORD@你的服务器IP:55100?look=quic&sni=www.bing.com&paths=8&ports=55100:55107&fec=1&harq=1#MyNode' -socks 127.0.0.1:10808
```

### 3. 分享链接格式

```text
skylarp://PASSWORD@host:port?look=quic&sni=www.bing.com&paths=8&ports=55100:55107&fec=1&harq=1#节点名称
```

### 4. `sing-box` Outbound 配置示例（Skylark）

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

## 本地复现测试

```bash
go test -v -race ./...
go test -tags with_low_memory ./...
```

完整线协议帧格式与状态机请参阅 [PROTOCOL.md](PROTOCOL.md)。

## 许可证

采用 [GNU GPLv3](COPYING) 开源协议（与 Skylark 保持一致）。Copyright (C) 2026 Lihai La LLC，详见 [LICENSE](LICENSE)。

如需在闭源商业产品中集成（豁免 GPLv3 开源传染义务），可联系 Lihai La LLC（`support@lihaila.com`）获取商业双许可授权。
