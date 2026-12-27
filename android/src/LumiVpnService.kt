package io.github.xiaoyumuxi.lumi

import android.app.*
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.util.Log
import java.util.concurrent.Executors

class LumiVpnService : VpnService() {
    companion object {
        const val START = "io.github.xiaoyumuxi.lumi.START"
        const val STOP = "io.github.xiaoyumuxi.lumi.STOP"
        private const val CHANNEL = "lumi_vpn"
        @Volatile var activeRunning: Boolean = false
        // Serialize native calls even across service recreation.
        private val worker = Executors.newSingleThreadExecutor()
    }

    private val connectivity by lazy {
        checkNotNull(getSystemService(android.net.ConnectivityManager::class.java))
    }
    private var observer: android.net.ConnectivityManager.NetworkCallback? = null
    private var tunnel: android.os.ParcelFileDescriptor? = null

    private val main = android.os.Handler(android.os.Looper.getMainLooper())
    private var currentNetwork: android.net.Network? = null
    private var checkLoss: Runnable? = null
    @Volatile private var warning = ""
    private val updateHealth: (String) -> Unit = { message ->
        worker.execute {
            if (running && message != warning) {
                runCatching {
                    getSystemService(NotificationManager::class.java).notify(9091, notification(message))
                    warning = message
                }
            }
        }
    }

    // Only a change of physical network invalidates in-flight measurements.
    // During a handover Android may report no default route briefly.
    private fun routeChanged(network: android.net.Network?) {
        if (network != null && network == currentNetwork) return
        if (network == null && checkLoss != null) return
        currentNetwork = network
        checkLoss?.let { main.removeCallbacks(it) }
        checkLoss = null
        runCatching { nativeCall { Rill.networkChanged(false) } }
        if (network == null) {
            val loss = object : Runnable {
                override fun run() {
                    worker.execute {
                        if (running && checkLoss === this) {
                            runCatching {
                                if (connectivity.activeNetwork == null) nativeCall { Rill.networkChanged(true) }
                            }
                        }
                    }
                }
            }
            checkLoss = loss
            main.postDelayed(loss, 1500)
        }
    }

    private fun observeNetworks() {
        val callback = object : android.net.ConnectivityManager.NetworkCallback() {
            private fun refresh() {
                worker.execute {
                    if (!running || observer !== this) return@execute
                    try {
                        val network = connectivity.activeNetwork
                        val external = network?.takeIf {
                            connectivity.getNetworkCapabilities(it)?.hasCapability(
                                android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true
                        }
                        if (network == null || external != null) routeChanged(external)
                        setUnderlyingNetworks(external?.let { arrayOf(it) })
                        val snapshot = connectivity.networkSnapshot() ?: "[]"
                        runCatching { nativeCall { Rill.updateNetworks(snapshot) } }
                    } catch (_: RuntimeException) {
                        Log.w("LumiVPN", "Cannot refresh underlying network")
                    }
                }
            }
            override fun onAvailable(network: android.net.Network) = refresh()
            override fun onLost(network: android.net.Network) = refresh()
            override fun onLinkPropertiesChanged(
                network: android.net.Network,
                link: android.net.LinkProperties
            ) = refresh()
            override fun onCapabilitiesChanged(
                network: android.net.Network,
                caps: android.net.NetworkCapabilities
            ) = refresh()
        }
        try {
            connectivity.registerDefaultNetworkCallback(callback)
            observer = callback
        } catch (_: RuntimeException) {
            Log.w("LumiVPN", "Network callbacks unavailable; using system default")
        }
    }

    private fun stopObserving() {
        checkLoss?.let { main.removeCallbacks(it) }
        checkLoss = null
        currentNetwork = null
        warning = ""
        runCatching { if (Rill.onHealth === updateHealth) Rill.onHealth = null }
        val callback = observer ?: return
        observer = null
        try {
            connectivity.unregisterNetworkCallback(callback)
        } catch (e: RuntimeException) {
            // Callback cleanup must not prevent Rust from closing the TUN.
            Log.w("LumiVPN", "Network callback cleanup failed", e)
        }
    }

    private var running = false // worker only

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            START -> {
                try {
                    startForeground(9091, notification(warning))
                } catch (e: RuntimeException) {
                    Log.e("LumiVPN", "Cannot enter foreground", e)
                    stopSelfResult(startId)
                    return START_NOT_STICKY
                }
                worker.execute {
                    if (!running) {
                        try {
                            check(prepare(this) == null) { "VPN permission missing" }
                            observeNetworks()
                            val tun = Builder().setSession("Lumi")
                                .setMtu(1500)
                                .addAddress("172.19.0.1", 30)
                                .addRoute("0.0.0.0", 0)
                                .addDnsServer("1.1.1.1")
                                .addDisallowedApplication(packageName)
                                // Inherit metering from the underlying network on Android 10+.
                                .apply { if (Build.VERSION.SDK_INT >= 29) setMetered(false) }
                                .establish() ?: error("VPN permission revoked")
                            // Keep a master FD until explicit disconnect, even on packet-loop failure.
                            tunnel = tun
                            runCatching {
                                nativeCall { Rill.setNativeLibDir(applicationInfo.nativeLibraryDir) }
                                connectivity.networkSnapshot()?.let { snap ->
                                    nativeCall { Rill.updateNetworks(snap) }
                                }
                            }
                            nativeCall { Rill.onHealth = updateHealth }
                            nativeCall { Rill.start(filesDir.absolutePath, tun.fd) }
                            running = true
                            activeRunning = true
                            runCatching { routeChanged(connectivity.activeNetwork) }
                            LumiTileService.requestSync(this)
                            LumiShortcuts.sync(this)
                        } catch (e: Exception) {
                            stopObserving()
                            runCatching { tunnel?.close() }
                            tunnel = null
                            android.os.Handler(mainLooper).post {
                                android.widget.Toast.makeText(this, "无法启动 Rust 核心，请检查活动配置与节点", android.widget.Toast.LENGTH_LONG).show()
                            }
                            Log.e("LumiVPN", "VPN startup failed", e)
                            stopSelfResult(startId)
                        }
                    }
                }
            }
            STOP -> worker.execute {
                shutdown()
                stopSelfResult(startId)
            }
            else -> worker.execute { if (!running) stopSelfResult(startId) }
        }
        return START_NOT_STICKY
    }

    private fun shutdown() {
        stopObserving()
        if (!running) return
        try {
            nativeCall { Rill.stop() }
        } catch (e: Exception) {
            Log.e("LumiVPN", "VPN shutdown failed", e)
        } finally {
            running = false
            activeRunning = false
            runCatching { tunnel?.close() }
            tunnel = null
            LumiTileService.requestSync(this)
            LumiShortcuts.sync(this)
        }
    }

    override fun onRevoke() {
        worker.execute { shutdown() }
        super.onRevoke()
    }

    override fun onDestroy() {
        worker.execute { shutdown() }
        super.onDestroy()
    }

    private fun notification(message: String): Notification {
        val builder = if (Build.VERSION.SDK_INT >= 26) {
            getSystemService(NotificationManager::class.java).createNotificationChannel(
                NotificationChannel(CHANNEL, "Lumi VPN", NotificationManager.IMPORTANCE_LOW)
            )
            Notification.Builder(this, CHANNEL)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)
        if (launchIntent != null) {
            val flags = if (Build.VERSION.SDK_INT >= 23) {
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }
            builder.setContentIntent(PendingIntent.getActivity(this, 0, launchIntent, flags))
        }
        return builder.setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Lumi VPN").setContentText(message.ifEmpty { "VPN 服务正在运行" })
            .setOnlyAlertOnce(true).setOngoing(true).build()
    }
}
