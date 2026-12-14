package com.lihaila.skylark.core

import android.content.Context
import com.lihaila.skylark.BuildConfig
import com.lihaila.skylark.data.AppState
import com.lihaila.skylark.data.Mode
import com.lihaila.skylark.data.PerAppMode
import com.lihaila.skylark.data.RuleAction
import com.lihaila.skylark.data.RuleType
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/** Builds a complete sing-box config from the app's simple settings. */
object ConfigBuilder {

    private val bundledRuleSets = listOfNotNull("geosite-cn", "geoip-cn", if (BuildConfig.AD_BLOCK) "geosite-category-ads-all" else null)
    // Supplementary WeChat domains not yet present in the bundled geosite-cn.srs.
    private val extraChinaDomains = listOf("wechatos.net", "wechatpay.com")
    // Private/link-local LAN subnets excluded from TUN (avoiding 172.19.0.1/30, 198.18.0.0/15, fc00::/18, fdfe:dcba:9876::1/126).
    private val lanExcludeCidrs = listOf(
        "10.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/15", "172.18.0.0/16", "172.20.0.0/14", "172.24.0.0/13",
        "192.168.0.0/16", "fe80::/10",
    )

    /** Copies the bundled rule sets out of assets so sing-box can read them as local files. */
    fun ruleDir(context: Context): File {
        val dir = File(context.filesDir, "rules").apply { mkdirs() }
        for (name in bundledRuleSets) {
            val f = File(dir, "$name.srs")
            if (!f.exists()) context.assets.open("rules/$name.srs").use { input -> f.outputStream().use { input.copyTo(it) } }
        }
        return dir
    }

    fun build(context: Context, state: AppState): String {
        val node = state.selected
        val s = state.settings
        val mode = if (node == null) Mode.DIRECT else state.mode
        val ruleDir = ruleDir(context)
        val usingRules = mode == Mode.RULE
        val blockAds = BuildConfig.AD_BLOCK && s.blockAds
        val home = Country.normalized(s.homeCountry)
        // For mainland China, use the bundled China geosite and geoip lists.
        val bypassChina = home == "CN"
        val homeGeoip = if (home.isNotBlank() && !bypassChina) Country.geoipFile(context, home).takeIf { it.exists() } else null

        // ---------- outbounds ----------
        val outbounds = JSONArray()
        if (node != null) outbounds.put(JSONObject(node.outbound).put("tag", "proxy"))
        outbounds.put(JSONObject().put("type", "direct").put("tag", "direct"))

        // ---------- rule sets ----------
        val ruleSets = JSONArray()
        fun local(tag: String) = ruleSets.put(
            JSONObject().put("type", "local").put("tag", tag).put("format", "binary").put("path", File(ruleDir, "$tag.srs").absolutePath)
        )
        val customGeoip = state.rules.filter { it.type == RuleType.GEOIP && !it.value.equals("LAN", true) }
            .map { it.value.lowercase() }.distinct()
        if (usingRules) {
            if (bypassChina || customGeoip.contains("cn")) { local("geosite-cn"); local("geoip-cn") }
            if (homeGeoip != null) {
                ruleSets.put(JSONObject().put("type", "local").put("tag", "geoip-home").put("format", "binary").put("path", homeGeoip.absolutePath))
            }
            if (blockAds) local("geosite-category-ads-all")
            for (code in customGeoip) {
                if (code == "cn") continue
                ruleSets.put(
                    JSONObject().put("type", "remote").put("tag", "geoip-$code").put("format", "binary")
                        .put("url", "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-$code.srs")
                        .put("download_detour", if (node != null) "proxy" else "direct")
                )
            }
        }

        // ---------- route ----------
        // DNS hijack, IPv6 reject, and private-LAN direct run before sniff so pre-match rejects
        // IPv6 on SYN (instant IPv4 fallback for dual-stack apps like WeChat) and avoids sniffing LAN/DNS.
        val rules = JSONArray()
        rules.put(JSONObject().put("protocol", "dns").put("action", "hijack-dns"))
        rules.put(JSONObject().put("port", 53).put("action", "hijack-dns"))
        if (!s.ipv6) {
            // Claim IPv6 on TUN and reject it cleanly so IPv6 never leaks out the physical interface.
            rules.put(JSONObject().put("ip_version", 6).put("action", "reject"))
        }
        rules.put(JSONObject().put("ip_is_private", true).put("outbound", "direct"))
        if (mode != Mode.DIRECT) {
            rules.put(JSONObject().put("action", "sniff").put("sniffer", JSONArray(listOf("http", "tls", "quic"))).put("timeout", "100ms"))
        }

        val dnsRules = JSONArray()
        if (usingRules) {
            for (r in state.rules) {
                val rule = when (r.type) {
                    RuleType.DOMAIN_SUFFIX -> JSONObject().put("domain_suffix", JSONArray(listOf(r.value)))
                    RuleType.DOMAIN -> JSONObject().put("domain", JSONArray(listOf(r.value)))
                    RuleType.DOMAIN_KEYWORD -> JSONObject().put("domain_keyword", JSONArray(listOf(r.value)))
                    RuleType.IP_CIDR -> JSONObject().put("ip_cidr", JSONArray(listOf(normalizeCidr(r.value))))
                    RuleType.GEOIP -> if (r.value.equals("LAN", true)) JSONObject().put("ip_is_private", true)
                    else JSONObject().put("rule_set", "geoip-${r.value.lowercase()}")
                }
                when (r.action) {
                    RuleAction.PROXY -> rule.put("outbound", if (node != null) "proxy" else "direct")
                    RuleAction.DIRECT -> rule.put("outbound", "direct")
                    RuleAction.REJECT -> rule.put("action", "reject")
                }
                rules.put(rule)

                // Domains sent direct should also resolve with the local DNS so CDNs pick a nearby server.
                if (r.action == RuleAction.DIRECT && r.type != RuleType.IP_CIDR && r.type != RuleType.GEOIP) {
                    dnsRules.put(JSONObject(rule.toString()).apply { remove("outbound"); put("server", "dns-direct") })
                }
            }
            if (blockAds) {
                rules.put(JSONObject().put("rule_set", "geosite-category-ads-all").put("action", "reject"))
                dnsRules.put(JSONObject().put("rule_set", "geosite-category-ads-all").put("action", "reject"))
            }
            if (home.isNotBlank() && !bypassChina) {
                val tld = JSONArray(listOf("." + Country.ccTld(home)))
                rules.put(JSONObject().put("domain_suffix", tld).put("outbound", "direct"))
                if (homeGeoip != null) rules.put(JSONObject().put("rule_set", "geoip-home").put("outbound", "direct"))
                dnsRules.put(JSONObject().put("domain_suffix", tld).put("server", "dns-direct"))
            }
            if (bypassChina) {
                rules.put(JSONObject().put("rule_set", JSONArray(listOf("geosite-cn", "geoip-cn"))).put("outbound", "direct"))
                rules.put(JSONObject().put("domain_suffix", JSONArray(extraChinaDomains)).put("outbound", "direct"))
                dnsRules.put(JSONObject().put("rule_set", "geosite-cn").put("server", "dns-direct"))
                dnsRules.put(JSONObject().put("domain_suffix", JSONArray(extraChinaDomains)).put("server", "dns-direct"))
            }
        }
        val useFakeIP = mode != Mode.DIRECT && node != null
        if (useFakeIP) {
            // Fall back from QUIC (UDP 443) to TCP/TLS on proxied traffic for reliable unlocking and connectivity.
            rules.put(JSONObject().put("protocol", "quic").put("action", "reject"))
        }

        val route = JSONObject()
            .put("rules", rules)
            .put("rule_set", ruleSets)
            .put("final", if (mode == Mode.DIRECT) "direct" else "proxy")
            .put("auto_detect_interface", true)
            .put("default_domain_resolver", "dns-direct")

        // ---------- dns ----------
        val dnsServers = JSONArray()
            .put(JSONObject().put("type", "udp").put("tag", "dns-direct").put("server", s.effectiveDirectDns))
        if (node != null) {
            dnsServers.put(JSONObject().put("type", "https").put("tag", "dns-remote").put("server", s.remoteDns).put("detour", "proxy"))
        }
        if (useFakeIP) {
            val fakeip = JSONObject().put("type", "fakeip").put("tag", "dns-fakeip").put("inet4_range", "198.18.0.0/15")
            if (s.ipv6) fakeip.put("inet6_range", "fc00::/18")
            dnsServers.put(fakeip)
            dnsRules.put(JSONObject().put("query_type", JSONArray(listOf("HTTPS"))).put("action", "predefined").put("rcode", "NOERROR"))
            dnsRules.put(JSONObject().put("query_type", JSONArray(listOf("A", "AAAA"))).put("server", "dns-fakeip").put("rewrite_ttl", 1))
        }
        val dns = JSONObject()
            .put("servers", dnsServers)
            .put("rules", dnsRules)
            .put("final", if (mode == Mode.DIRECT || node == null) "dns-direct" else "dns-remote")
            .put("strategy", if (s.ipv6) "prefer_ipv4" else "ipv4_only")
            // Restore domain names for direct-resolved IPs (e.g. WeChat MMTLS without TLS SNI).
            .put("reverse_mapping", true)

        // ---------- tun ----------
        // Always include an IPv6 address so the tunnel claims ::/0 (rejected above when IPv6 is off).
        val address = JSONArray().put("172.19.0.1/30").put("fdfe:dcba:9876::1/126")
        val tun = JSONObject()
            .put("type", "tun").put("tag", "tun-in")
            .put("address", address)
            .put("mtu", 9000)
            .put("route_exclude_address", JSONArray(lanExcludeCidrs))
            // The "system" stack's local TCP relay stalls on some phones (Pixel 8a); gVisor is self-contained.
            .put("stack", "gvisor")
            .put("auto_route", true)
            .put("strict_route", true)
        val pkgs = JSONArray(s.perAppPackages.toList())
        when (s.perAppMode) {
            PerAppMode.BYPASS -> if (pkgs.length() > 0) tun.put("exclude_package", pkgs)
            PerAppMode.ONLY -> if (pkgs.length() > 0) tun.put("include_package", pkgs)
            PerAppMode.OFF -> {}
        }

        return JSONObject()
            .put("log", JSONObject().put("level", "info"))
            // Reality rejects clients whose clock is off; don't trust the phone's clock.
            .put("ntp", JSONObject().put("enabled", true).put("server", "ntp.aliyun.com").put("server_port", 123)
                .put("interval", "30m").put("domain_resolver", "dns-direct"))
            .put("dns", dns)
            .put("inbounds", JSONArray().put(tun))
            .put("outbounds", outbounds)
            .put("route", route)
            .put("experimental", JSONObject().put("cache_file", JSONObject().put("enabled", true).put("store_fakeip", useFakeIP)))
            .toString(2)
    }

    private fun normalizeCidr(raw: String): String {
        val v = raw.trim()
        if ("/" in v) return v
        return if (":" in v) "$v/128" else "$v/32"
    }
}
