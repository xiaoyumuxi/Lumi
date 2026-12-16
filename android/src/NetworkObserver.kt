package io.github.xiaoyumuxi.lumi

import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import java.net.NetworkInterface
import org.json.JSONArray
import org.json.JSONObject

// Read the app's default (Lumi itself is excluded from the VPN), not the
// most recently available network. The first entry is always the default.
internal fun ConnectivityManager.networkSnapshot(): String? {
    val active = activeNetwork ?: return null
    val result = JSONArray()
    val seen = mutableSetOf<String>()
    @Suppress("DEPRECATION")
    for (network in listOf(active) + allNetworks) {
        val caps = getNetworkCapabilities(network) ?: continue
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
        val link = getLinkProperties(network) ?: continue
        val name = link.interfaceName ?: continue
        if (name in seen) continue
        // A secondary interface can disappear between the two Android API calls.
        val (index, mtu) = try {
            val iface = NetworkInterface.getByName(name) ?: continue
            if (iface.index <= 0 || iface.isLoopback || !iface.isUp) continue
            iface.index to iface.mtu
        } catch (_: java.net.SocketException) {
            if (network == active) return null
            continue
        }
        val addresses = link.linkAddresses.mapNotNull {
            val ip = it.address
            if (ip.isLoopbackAddress || ip.isAnyLocalAddress || ip.hostAddress == "172.19.0.1") null
            else "${ip.hostAddress?.substringBefore('%')}/${it.prefixLength}"
        }
        if (addresses.isEmpty()) continue
        // Never silently promote a secondary network during a handover.
        if (result.length() == 0 && network != active) return null
        seen.add(name)
        val type = when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            else -> "other"
        }
        result.put(JSONObject().put("name", name).put("index", index)
            .put("mtu", mtu).put("type", type).put("addresses", JSONArray(addresses))
            .put("dns", JSONArray(link.dnsServers.map { it.hostAddress }))
            .put("expensive", !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)))
    }
    return if (result.length() > 0 && activeNetwork == active) result.toString() else null
}

internal class NetworkObserver(private val changed: () -> Unit) : ConnectivityManager.NetworkCallback() {
    override fun onAvailable(network: Network) = changed()
    override fun onLost(network: Network) = changed()
    override fun onLinkPropertiesChanged(network: Network, link: LinkProperties) = changed()
    override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) = changed()
}
