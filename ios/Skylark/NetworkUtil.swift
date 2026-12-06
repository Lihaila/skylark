import Darwin
import Foundation
import Libbox
import Network

enum NetworkUtil {
    private static let setupLock = NSLock()
    private static var libboxReady = false

    static func ensureLibboxSetup() {
        setupLock.lock()
        defer { setupLock.unlock() }
        guard !libboxReady else { return }
        for dir in [AppGroup.workDir, AppGroup.tempDir] {
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        }
        let o = LibboxSetupOptions()
        o.basePath = AppGroup.container.path
        o.workingPath = AppGroup.workDir.path
        o.tempPath = AppGroup.tempDir.path
        o.crashReportSource = "app"
        var err: NSError?
        LibboxSetup(o, &err)
        libboxReady = (err == nil)
    }

    /// Real end-to-end latency test through each node using sing-box URLTest (`generate_204`).
    /// Works accurately for all protocols (including Hysteria2/TUIC UDP) and bypasses system proxies like Clash.
    static func urlTestAll(
        _ nodes: [Node],
        directDns: String,
        timeoutMs: Int = 5000,
        onResult: @escaping @Sendable (String, Int) -> Void
    ) async {
        guard !nodes.isEmpty else { return }
        ensureLibboxSetup()

        // Filter out nodes whose outbound JSON cannot be parsed individually.
        var valid: [(node: Node, tag: String, outbound: [String: Any])] = []
        for (idx, n) in nodes.enumerated() {
            if var o = (try? JSONSerialization.jsonObject(with: Data(n.outbound.utf8))) as? [String: Any],
               o["type"] as? String != nil {
                let tag = "n\(idx)"
                o["tag"] = tag
                valid.append((n, tag, o))
            } else {
                onResult(n.id, -1)
            }
        }
        guard !valid.isEmpty else { return }

        guard let port = pickFreeLoopbackPort() else {
            await fallbackTcpPingAll(valid.map(\.node), onResult: onResult)
            return
        }

        let secret = UUID().uuidString
        var outbounds: [[String: Any]] = valid.map(\.outbound)
        outbounds.append(["type": "direct", "tag": "direct"])
        let dnsServer = directDns.trimmingCharacters(in: .whitespacesAndNewlines)
        let configObj: [String: Any] = [
            "log": ["level": "error"],
            "dns": [
                "servers": [["type": "udp", "tag": "dns-direct", "server": dnsServer.isEmpty ? "1.1.1.1" : dnsServer]],
                "final": "dns-direct",
                "strategy": "ipv4_only",
            ],
            "inbounds": [] as [[String: Any]],
            "outbounds": outbounds,
            "route": [
                "final": "direct",
                "auto_detect_interface": true,
                "default_domain_resolver": "dns-direct",
            ],
            "experimental": [
                "clash_api": [
                    "external_controller": "127.0.0.1:\(port)",
                    "secret": secret,
                ],
            ],
        ]
        guard let configData = try? JSONSerialization.data(withJSONObject: configObj),
              let configJSON = String(data: configData, encoding: .utf8) else {
            await fallbackTcpPingAll(valid.map(\.node), onResult: onResult)
            return
        }

        let platform = ProbePlatform()
        var err: NSError?
        // Do NOT call server.start(): we never touch the App Group command.sock used by the VPN tunnel.
        guard let server = LibboxNewCommandServer(platform, platform, &err) else {
            await fallbackTcpPingAll(valid.map(\.node), onResult: onResult)
            return
        }
        defer {
            try? server.closeService()
            server.close()
            platform.reset()
        }

        do {
            try server.startOrReloadService(configJSON, options: LibboxOverrideOptions())
        } catch {
            await fallbackTcpPingAll(valid.map(\.node), onResult: onResult)
            return
        }

        // Loopback session with proxy explicitly disabled so Clash/system proxies cannot intercept 127.0.0.1.
        let sessionCfg = URLSessionConfiguration.ephemeral
        sessionCfg.connectionProxyDictionary = [:]
        sessionCfg.timeoutIntervalForRequest = TimeInterval(timeoutMs) / 1000.0 + 2.0
        let session = URLSession(configuration: sessionCfg)
        defer { session.invalidateAndCancel() }

        let testURL = "https://www.gstatic.com/generate_204"
        await withTaskGroup(of: Void.self) { group in
            for item in valid {
                group.addTask {
                    let delay = await queryDelay(session: session, port: port, secret: secret, tag: item.tag, testURL: testURL, timeoutMs: timeoutMs)
                    onResult(item.node.id, delay)
                }
            }
        }
    }

    private static func queryDelay(
        session: URLSession,
        port: UInt16,
        secret: String,
        tag: String,
        testURL: String,
        timeoutMs: Int
    ) async -> Int {
        var comps = URLComponents()
        comps.scheme = "http"
        comps.host = "127.0.0.1"
        comps.port = Int(port)
        comps.path = "/proxies/\(tag)/delay"
        comps.queryItems = [
            URLQueryItem(name: "url", value: testURL),
            URLQueryItem(name: "timeout", value: "\(timeoutMs)"),
        ]
        guard let url = comps.url else { return -1 }
        var req = URLRequest(url: url)
        req.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization")
        do {
            let (data, resp) = try await session.data(for: req)
            guard let http = resp as? HTTPURLResponse, http.statusCode == 200,
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let delay = obj["delay"] as? Int, delay > 0 else {
                return -1
            }
            return delay
        } catch {
            return -1
        }
    }

    private static func fallbackTcpPingAll(_ nodes: [Node], onResult: @escaping @Sendable (String, Int) -> Void) async {
        await withTaskGroup(of: Void.self) { group in
            for n in nodes {
                group.addTask {
                    let r = await tcpPing(n)
                    onResult(n.id, r)
                }
            }
        }
    }

    private static func pickFreeLoopbackPort() -> UInt16? {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let bindRes = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0 else { return nil }
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameRes = withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(fd, $0, &len)
            }
        }
        guard nameRes == 0 else { return nil }
        return UInt16(bigEndian: addr.sin_port)
    }

    /// Direct TCP handshake time to the server in ms (bypassing system proxies), or -1 if unreachable within 3 s.
    static func tcpPing(_ node: Node) async -> Int {
        guard node.port > 0, let port = NWEndpoint.Port(rawValue: UInt16(node.port)) else { return -1 }
        let params = NWParameters.tcp
        params.preferNoProxies = true
        let conn = NWConnection(host: NWEndpoint.Host(node.server), port: port, using: params)
        let start = Date()
        return await withCheckedContinuation { cont in
            let lock = NSLock()
            var done = false
            func finish(_ v: Int) {
                lock.lock(); defer { lock.unlock() }
                guard !done else { return }
                done = true
                conn.cancel()
                cont.resume(returning: v)
            }
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready: finish(Int(Date().timeIntervalSince(start) * 1000))
                case .failed, .cancelled: finish(-1)
                default: break
                }
            }
            conn.start(queue: .global())
            DispatchQueue.global().asyncAfter(deadline: .now() + 3) { finish(-1) }
        }
    }

    static func fetchSubscription(_ url: String) async throws -> [Node] {
        guard let u = URL(string: url) else { throw ImportError.message("Invalid URL") }
        var req = URLRequest(url: u)
        req.timeoutInterval = 20
        req.setValue("Skylark/1.0 (sing-box 1.14; v2ray links)", forHTTPHeaderField: "User-Agent")
        let (data, resp) = try await URLSession.shared.data(for: req)
        if let code = (resp as? HTTPURLResponse)?.statusCode, !(200..<300).contains(code) { throw ImportError.message("HTTP \(code)") }
        let nodes = LinkParser.parseText(String(decoding: data, as: UTF8.self))
        if nodes.isEmpty { throw ImportError.message(String(localized: "No servers found in subscription", bundle: .app)) }
        return nodes
    }

    /// Downloads `sub` and replaces its nodes. Returns the node count.
    @MainActor
    static func updateSubscription(_ sub: Subscription) async throws -> Int {
        let nodes = try await fetchSubscription(sub.url)
        var s = sub
        s.updatedAt = Date()
        Store.shared.replaceSubNodes(s, nodes)
        return nodes.count
    }
}

/// Minimal Libbox platform interface for in-process latency probing (no TUN, binds to physical interface).
private final class ProbePlatform: NSObject, LibboxPlatformInterfaceProtocol, LibboxCommandServerHandlerProtocol {
    private var monitor: NWPathMonitor?
    private var currentPath: Network.NWPath?
    private let queue = DispatchQueue(label: "skylark.probe.path")

    func reset() {
        monitor?.cancel()
        monitor = nil
        currentPath = nil
    }

    func openTun(_ options: (any LibboxTunOptionsProtocol)?, ret0_: UnsafeMutablePointer<Int32>?) throws {
        throw ImportError.message("tun not used in probe")
    }
    func usePlatformAutoDetectControl() -> Bool { false }
    func autoDetectControl(_ fd: Int32) throws {}
    func underNetworkExtension() -> Bool { false }
    func includeAllNetworks() -> Bool { false }

    func startDefaultInterfaceMonitor(_ listener: (any LibboxInterfaceUpdateListenerProtocol)?) throws {
        guard let listener else { return }
        let m = NWPathMonitor()
        monitor = m
        let first = DispatchSemaphore(value: 0)
        var signalled = false
        m.pathUpdateHandler = { [weak self] path in
            self?.currentPath = path
            if path.status == .unsatisfied {
                listener.updateDefaultInterface("", interfaceIndex: -1, isExpensive: false, isConstrained: false)
            } else if let iface = path.availableInterfaces.first(where: { !$0.name.hasPrefix("utun") }) ?? path.availableInterfaces.first {
                listener.updateDefaultInterface(iface.name, interfaceIndex: Int32(iface.index),
                                                isExpensive: path.isExpensive, isConstrained: path.isConstrained)
            }
            if !signalled { signalled = true; first.signal() }
        }
        m.start(queue: queue)
        _ = first.wait(timeout: .now() + 2)
    }

    func closeDefaultInterfaceMonitor(_ listener: (any LibboxInterfaceUpdateListenerProtocol)?) throws {
        monitor?.cancel()
        monitor = nil
    }

    func getInterfaces() throws -> any LibboxNetworkInterfaceIteratorProtocol {
        let ifaces = (currentPath?.availableInterfaces ?? [])
            .filter { !$0.name.hasPrefix("utun") }
            .map { i -> LibboxNetworkInterface in
                let n = LibboxNetworkInterface()
                n.name = i.name
                n.index = Int32(i.index)
                switch i.type {
                case .wifi: n.type = LibboxInterfaceTypeWIFI
                case .cellular: n.type = LibboxInterfaceTypeCellular
                case .wiredEthernet: n.type = LibboxInterfaceTypeEthernet
                default: n.type = LibboxInterfaceTypeOther
                }
                return n
            }
        return ProbeInterfaceIterator(ifaces)
    }

    func localDNSTransport() -> (any LibboxLocalDNSTransportProtocol)? { nil }
    func findConnectionOwner(_ ipProtocol: Int32, sourceAddress: String?, sourcePort: Int32, destinationAddress: String?, destinationPort: Int32) throws -> LibboxConnectionOwner {
        throw ImportError.message("not supported")
    }
    func readWIFIState() -> LibboxWIFIState? { nil }
    func clearDNSCache() {}
    func send(_ notification: LibboxNotification?) throws {}
    func cancelNotification(_ identifier: String?, typeID: Int32) throws {}
    func startNeighborMonitor(_ listener: (any LibboxNeighborUpdateListenerProtocol)?) throws {}
    func closeNeighborMonitor(_ listener: (any LibboxNeighborUpdateListenerProtocol)?) throws {}
    func registerMyInterface(_ name: String?) {}
    func usePlatformShell() -> Bool { false }
    func checkPlatformShell() throws { throw ImportError.message("not supported") }
    func openShellSession(_ user: LibboxPlatformUser?, command: String?, environ: (any LibboxStringIteratorProtocol)?, term: String?, rows: Int32, cols: Int32) throws -> any LibboxShellSessionProtocol {
        throw ImportError.message("not supported")
    }
    func lookupUser(_ username: String?) throws -> LibboxPlatformUser { throw ImportError.message("not supported") }
    func lookupSFTPServer(_ error: NSErrorPointer) -> String { "" }
    func readSystemSSHHostKey(_ error: NSErrorPointer) -> String { "" }
    func tailscaleHostname() -> String { "" }
    func usePlatformBridge() -> Bool { false }
    func createBridge(_ options: LibboxBridgeOptions?) throws -> any LibboxBridgeSessionProtocol { throw ImportError.message("not supported") }

    func serviceStop() throws {}
    func serviceReload() throws {}
    func getSystemProxyStatus() throws -> LibboxSystemProxyStatus { LibboxSystemProxyStatus() }
    func setSystemProxyEnabled(_ enabled: Bool) throws {}
    func triggerNativeCrash() throws {}
    func writeDebugMessage(_ message: String?) {}
    func connectSSHAgent(_ ret0_: UnsafeMutablePointer<Int32>?) throws { throw ImportError.message("not supported") }
}

private final class ProbeInterfaceIterator: NSObject, LibboxNetworkInterfaceIteratorProtocol {
    private var items: [LibboxNetworkInterface]
    init(_ items: [LibboxNetworkInterface]) { self.items = items }
    func hasNext() -> Bool { !items.isEmpty }
    func next() -> LibboxNetworkInterface? { items.isEmpty ? nil : items.removeFirst() }
}

enum ImportError: LocalizedError {
    case message(String)
    var errorDescription: String? { if case let .message(m) = self { return m }; return nil }
}
