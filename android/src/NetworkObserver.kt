package io.github.xiaoyumuxi.lumi

import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import java.net.Inet4Address
import java.net.NetworkInterface
import org.json.JSONArray
import org.json.JSONObject

// Read the app's default (Lumi itself is excluded from the VPN) and secondary
// non-VPN networks for the embedded Tailscale helper, which cannot enumerate
// interfaces via netlink on Android 11+. The first entry is always the default.
internal fun ConnectivityManager.networkSnapshot(): String? {
    val active = activeNetwork ?: return null
    val result = JSONArray()
    val seen = mutableSetOf<String>()
    @Suppress("DEPRECATION")
    val candidates = listOf(active) + allNetworks.filter { it != active }
    for (network in candidates) {
        val caps = getNetworkCapabilities(network) ?: continue
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        ) continue
        val link = getLinkProperties(network) ?: continue
        val name = link.interfaceName ?: continue
        if (name in seen) continue
        val addresses = link.linkAddresses.mapNotNull {
            val ip = it.address
            if (ip.isLoopbackAddress || ip.isAnyLocalAddress || ip.hostAddress == "172.19.0.1") null
            else "${ip.hostAddress?.substringBefore('%')}/${it.prefixLength}"
        }
        if (addresses.isEmpty()) continue
        // Never silently promote a secondary network during a handover.
        if (result.length() == 0 && network != active) return null
        val (index, mtu) = try {
            val iface = NetworkInterface.getByName(name)
            if (iface != null && iface.index > 0 && !iface.isLoopback) {
                iface.index to if (iface.mtu > 0) iface.mtu else 1500
            } else {
                (100 + result.length()) to 1500
            }
        } catch (_: Exception) {
            (100 + result.length()) to 1500
        }
        val gateway = link.routes.firstOrNull { route ->
            route.isDefaultRoute && route.gateway is Inet4Address && route.gateway?.isAnyLocalAddress == false
        }?.gateway?.hostAddress.orEmpty()
        seen.add(name)
        val type = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            else -> "other"
        }
        result.put(
            JSONObject()
                .put("name", name)
                .put("index", index)
                .put("mtu", mtu)
                .put("type", type)
                .put("addresses", JSONArray(addresses))
                .put("dns", JSONArray(link.dnsServers.mapNotNull { it.hostAddress }))
                .put("gateway", gateway)
                .put("expensive", !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED))
        )
    }
    return if (result.length() > 0 && activeNetwork == active) result.toString() else null
}
