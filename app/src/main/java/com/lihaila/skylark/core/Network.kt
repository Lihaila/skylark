package com.lihaila.skylark.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network as AndroidNetwork
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.system.OsConstants
import com.lihaila.skylark.data.AppStore
import com.lihaila.skylark.data.Node
import com.lihaila.skylark.data.Subscription
import com.lihaila.skylark.vpn.SkylarkVpnService
import io.nekohasekai.libbox.BridgeOptions
import io.nekohasekai.libbox.BridgeSession
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NeighborUpdateListener
import io.nekohasekai.libbox.NetworkInterface as BoxInterface
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.Notification as BoxNotification
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.PlatformUser
import io.nekohasekai.libbox.ShellSession
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.SystemProxyStatus
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import java.util.UUID

object Network {

    private const val TEST_URL = "https://www.gstatic.com/generate_204"

    private data class ProbeItem(val node: Node, val tag: String, val outbound: JSONObject)

    /**
     * Real end-to-end latency test through each node using sing-box URLTest (`generate_204`).
     * Works accurately for all protocols (including Hysteria2 / TUIC UDP) and bypasses the active VPN tunnel.
     */
    suspend fun urlTestAll(
        context: Context,
        nodes: List<Node>,
        directDns: String,
        timeoutMs: Int = 5000,
        onResult: (String, Int) -> Unit,
    ) {
        if (nodes.isEmpty()) return

        val valid = mutableListOf<ProbeItem>()
        nodes.forEachIndexed { idx, node ->
            val obj = runCatching { JSONObject(node.outbound) }.getOrNull()
            if (obj != null && obj.optString("type").isNotEmpty()) {
                val tag = "n$idx"
                obj.put("tag", tag)
                valid.add(ProbeItem(node, tag, obj))
            } else {
                onResult(node.id, -1)
            }
        }
        if (valid.isEmpty()) return

        val port = withContext(Dispatchers.IO) { pickFreeLoopbackPort() }
        if (port == null) {
            pingAll(valid.map { it.node }, onResult)
            return
        }

        val appContext = context.applicationContext
        val secret = UUID.randomUUID().toString()
        val platform = ProbePlatform(appContext)
        val server = withContext(Dispatchers.IO) {
            runCatching {
                SkylarkVpnService.ensureLibbox(appContext)
                // Do NOT call server.start(): never touch command.sock used by SkylarkVpnService.
                Libbox.newCommandServer(platform, platform)
            }.getOrNull()
        }
        if (server == null) {
            platform.reset()
            pingAll(valid.map { it.node }, onResult)
            return
        }

        var testable: List<ProbeItem> = valid
        try {
            val started = withContext(Dispatchers.IO) {
                val initialConfig = buildProbeConfig(testable, directDns, port, secret)
                if (runCatching { server.startOrReloadService(initialConfig, OverrideOptions()) }.isSuccess) {
                    true
                } else if (testable.size > 1) {
                    // One malformed node can make sing-box reject the combined config; keep the valid ones.
                    val kept = mutableListOf<ProbeItem>()
                    for (item in testable) {
                        val singleCfg = buildProbeConfig(listOf(item), directDns, port, secret)
                        if (runCatching { Libbox.checkConfig(singleCfg) }.isSuccess) {
                            kept.add(item)
                        } else {
                            onResult(item.node.id, -1)
                        }
                    }
                    testable = kept
                    if (testable.isEmpty()) {
                        true
                    } else {
                        val filteredConfig = buildProbeConfig(testable, directDns, port, secret)
                        runCatching { server.startOrReloadService(filteredConfig, OverrideOptions()) }.isSuccess
                    }
                } else {
                    false
                }
            }

            if (!started) {
                pingAll(testable.map { it.node }, onResult)
                return
            }
            if (testable.isEmpty()) return

            coroutineScope {
                val limit = Semaphore(16)
                testable.map { item ->
                    async(Dispatchers.IO) {
                        limit.withPermit {
                            val delay = queryDelay(port, secret, item.tag, timeoutMs)
                            onResult(item.node.id, delay)
                        }
                    }
                }.awaitAll()
            }
        } finally {
            withContext(NonCancellable + Dispatchers.IO) {
                runCatching { server.closeService() }
                runCatching { server.close() }
                platform.reset()
            }
        }
    }

    private fun buildProbeConfig(items: List<ProbeItem>, directDns: String, port: Int, secret: String): String {
        val outbounds = JSONArray()
        items.forEach { outbounds.put(it.outbound) }
        outbounds.put(JSONObject().put("type", "direct").put("tag", "direct"))
        val dnsServer = directDns.trim().ifEmpty { "1.1.1.1" }
        return JSONObject()
            .put("log", JSONObject().put("level", "error"))
            .put(
                "dns",
                JSONObject()
                    .put("servers", JSONArray().put(JSONObject().put("type", "udp").put("tag", "dns-direct").put("server", dnsServer)))
                    .put("final", "dns-direct")
                    .put("strategy", "ipv4_only"),
            )
            .put("inbounds", JSONArray())
            .put("outbounds", outbounds)
            .put(
                "route",
                JSONObject()
                    .put("final", "direct")
                    .put("auto_detect_interface", true)
                    .put("default_domain_resolver", "dns-direct"),
            )
            .put(
                "experimental",
                JSONObject().put(
                    "clash_api",
                    JSONObject().put("external_controller", "127.0.0.1:$port").put("secret", secret),
                ),
            )
            .toString()
    }

    private fun pickFreeLoopbackPort(): Int? = runCatching {
        ServerSocket(0, 0, InetAddress.getByName("127.0.0.1")).use { it.localPort }
    }.getOrNull()

    /**
     * Queries the local loopback Clash API using HTTP/1.0 over a direct socket.
     * Avoids Android's cleartext NetworkSecurityPolicy and ignores any system HTTP proxy.
     */
    private fun queryDelay(port: Int, secret: String, tag: String, timeoutMs: Int): Int {
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress("127.0.0.1", port), 2000)
                socket.soTimeout = timeoutMs + 2000
                val encodedUrl = URLEncoder.encode(TEST_URL, "UTF-8")
                val request = "GET /proxies/$tag/delay?url=$encodedUrl&timeout=$timeoutMs HTTP/1.0\r\n" +
                    "Host: 127.0.0.1:$port\r\n" +
                    "Authorization: Bearer $secret\r\n" +
                    "Connection: close\r\n\r\n"
                socket.getOutputStream().write(request.toByteArray(Charsets.US_ASCII))
                socket.getOutputStream().flush()

                val raw = ByteArrayOutputStream()
                val buf = ByteArray(1024)
                val input = socket.getInputStream()
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    raw.write(buf, 0, n)
                }
                val text = raw.toString(Charsets.UTF_8.name())
                val sep = text.indexOf("\r\n\r\n")
                if (sep < 0) return -1
                val statusLine = text.substringBefore("\r\n")
                val code = statusLine.split(' ').getOrNull(1)?.toIntOrNull() ?: return -1
                if (code != 200) return -1
                val body = text.substring(sep + 4).trim()
                val delay = JSONObject(body).optInt("delay", -1)
                if (delay > 0) delay else -1
            }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Throwable) {
            -1
        }
    }

    /** TCP handshake time to the server in ms, or -1 if unreachable. */
    suspend fun tcpPing(node: Node, timeoutMs: Int = 3000): Int = withContext(Dispatchers.IO) {
        runCatching {
            Socket().use { socket ->
                val start = System.nanoTime()
                socket.connect(InetSocketAddress(node.server, node.port), timeoutMs)
                ((System.nanoTime() - start) / 1_000_000).toInt()
            }
        }.getOrDefault(-1)
    }

    suspend fun pingAll(nodes: List<Node>, onResult: (String, Int) -> Unit) = coroutineScope {
        val limit = Semaphore(16)
        nodes.map { n -> async { limit.withPermit { onResult(n.id, tcpPing(n)) } } }.awaitAll()
    }

    suspend fun fetchSubscription(url: String): List<Node> = withContext(Dispatchers.IO) {
        val conn = URL(url).openConnection() as HttpURLConnection
        conn.connectTimeout = 15000
        conn.readTimeout = 20000
        conn.setRequestProperty("User-Agent", "Skylark/1.0 (sing-box 1.14; v2ray links)")
        try {
            if (conn.responseCode !in 200..299) error("HTTP ${conn.responseCode}")
            val body = conn.inputStream.bufferedReader().readText()
            LinkParser.parseText(body).ifEmpty { error("No servers found in subscription") }
        } finally {
            conn.disconnect()
        }
    }

    /** Downloads [sub] and replaces its nodes. Returns the node count. */
    suspend fun updateSubscription(sub: Subscription): Int {
        val nodes = fetchSubscription(sub.url)
        AppStore.replaceSubNodes(sub.copy(updatedAt = System.currentTimeMillis()), nodes)
        return nodes.size
    }
}

/** Minimal Libbox platform interface for in-process latency probing (no TUN, protects sockets if VPN is active). */
private class ProbePlatform(context: Context) : PlatformInterface, CommandServerHandler {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)
    @Volatile private var networkCallback: ConnectivityManager.NetworkCallback? = null

    fun reset() {
        val cb = networkCallback
        networkCallback = null
        if (cb != null) runCatching { connectivity.unregisterNetworkCallback(cb) }
    }

    override fun openTun(options: TunOptions): Int = error("tun not used in probe")
    override fun usePlatformAutoDetectInterfaceControl() = true
    override fun autoDetectInterfaceControl(fd: Int) {
        SkylarkVpnService.protectIfActive(fd)
    }

    override fun localDNSTransport(): LocalDNSTransport? = null
    override fun findConnectionOwner(
        ipProtocol: Int, sourceAddress: String, sourcePort: Int, destinationAddress: String, destinationPort: Int,
    ): ConnectionOwner = error("not supported")

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        fun report(network: AndroidNetwork) {
            val lp = connectivity.getLinkProperties(network) ?: return
            val name = lp.interfaceName ?: return
            val caps = connectivity.getNetworkCapabilities(network)
            val index = runCatching { java.net.NetworkInterface.getByName(name)?.index ?: -1 }.getOrDefault(-1)
            val expensive = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false
            listener.updateDefaultInterface(name, index, expensive, false)
        }

        // Report a physical (non-VPN) internet interface right away even when VPN is connected.
        @Suppress("DEPRECATION")
        val nonVpn = connectivity.allNetworks.filter { n ->
            connectivity.getNetworkCapabilities(n)?.let {
                it.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) && !it.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            } == true
        }
        val active = connectivity.activeNetwork
        val initial = nonVpn.firstOrNull { it == active }
            ?: nonVpn.firstOrNull { connectivity.getNetworkCapabilities(it)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true }
            ?: nonVpn.firstOrNull()
        initial?.let { report(it) }

        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: AndroidNetwork) = report(network)
            override fun onLinkPropertiesChanged(network: AndroidNetwork, linkProperties: LinkProperties) = report(network)
            override fun onCapabilitiesChanged(network: AndroidNetwork, caps: NetworkCapabilities) = report(network)
            override fun onLost(network: AndroidNetwork) {
                listener.updateDefaultInterface("", -1, false, false)
            }
        }
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching {
            connectivity.registerNetworkCallback(request, callback)
            networkCallback = callback
        }
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) = reset()

    @Suppress("DEPRECATION")
    override fun getInterfaces(): NetworkInterfaceIterator {
        val list = connectivity.allNetworks.mapNotNull { network ->
            val lp = connectivity.getLinkProperties(network) ?: return@mapNotNull null
            val caps = connectivity.getNetworkCapabilities(network) ?: return@mapNotNull null
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@mapNotNull null
            val name = lp.interfaceName ?: return@mapNotNull null
            val jni = runCatching { java.net.NetworkInterface.getByName(name) }.getOrNull() ?: return@mapNotNull null
            BoxInterface().apply {
                this.name = name
                index = jni.index
                mtu = runCatching { jni.mtu }.getOrDefault(1500)
                addresses = ProbeStrings(lp.linkAddresses.map { "${it.address.hostAddress?.substringBefore('%')}/${it.prefixLength}" })
                var f = 0
                if (jni.isUp) f = f or OsConstants.IFF_UP or OsConstants.IFF_RUNNING
                if (jni.isLoopback) f = f or OsConstants.IFF_LOOPBACK
                if (jni.isPointToPoint) f = f or OsConstants.IFF_POINTOPOINT
                if (jni.supportsMulticast()) f = f or OsConstants.IFF_MULTICAST
                flags = f
                type = when {
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                    else -> Libbox.InterfaceTypeOther
                }
                dnsServer = ProbeStrings(lp.dnsServers.mapNotNull { it.hostAddress })
                metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            }
        }
        return object : NetworkInterfaceIterator {
            val it = list.iterator()
            override fun hasNext() = it.hasNext()
            override fun next(): BoxInterface = it.next()
        }
    }

    override fun underNetworkExtension() = false
    override fun includeAllNetworks() = false
    override fun readWIFIState(): WIFIState? = null
    override fun clearDNSCache() {}
    override fun sendNotification(notification: BoxNotification?) {}
    override fun cancelNotification(identifier: String?, typeID: Int) {}
    override fun startNeighborMonitor(listener: NeighborUpdateListener?) {}
    override fun closeNeighborMonitor(listener: NeighborUpdateListener?) {}
    override fun registerMyInterface(name: String?) {}
    override fun usePlatformShell() = false
    override fun checkPlatformShell() = error("unsupported")
    override fun openShellSession(
        user: PlatformUser?, command: String?, environ: StringIterator?, term: String?, rows: Int, cols: Int,
    ): ShellSession = error("unsupported")
    override fun lookupUser(username: String?): PlatformUser = error("unsupported")
    override fun lookupSFTPServer(): String = error("unsupported")
    override fun readSystemSSHHostKey(): String = error("unsupported")
    override fun tailscaleHostname(): String = ""
    override fun usePlatformBridge() = false
    override fun createBridge(options: BridgeOptions?): BridgeSession = error("unsupported")

    override fun serviceStop() {}
    override fun serviceReload() {}
    override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus()
    override fun setSystemProxyEnabled(enabled: Boolean) {}
    override fun triggerNativeCrash() {}
    override fun writeDebugMessage(message: String?) {}
    override fun connectSSHAgent(): Int = error("unsupported")

    private class ProbeStrings(private val values: List<String>) : StringIterator {
        private var i = 0
        override fun len() = values.size
        override fun hasNext() = i < values.size
        override fun next() = values[i++]
    }
}
