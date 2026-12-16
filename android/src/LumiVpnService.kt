package io.github.xiaoyumuxi.lumi

import android.app.*
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.widget.Toast
import lumicore.Lumicore

class LumiVpnService : VpnService() {
    companion object {
        const val START = "io.github.xiaoyumuxi.lumi.START"
        const val STOP = "io.github.xiaoyumuxi.lumi.STOP"
        private const val CHANNEL = "lumi_vpn"
        private val worker = LumiCore.worker
    }

    private val connectivity by lazy {
        checkNotNull(getSystemService(android.net.ConnectivityManager::class.java))
    }
    private var observer: NetworkObserver? = null

    private fun observeNetworks() {
        val callback = NetworkObserver {
            worker.execute {
                if (session?.closed == false) try {
                    Lumicore.updateNetworks(connectivity.networkSnapshot() ?: "[]")
                } catch (e: Exception) {
                    Log.w("LumiVPN", "Network refresh failed", e)
                }
            }
        }
        connectivity.registerDefaultNetworkCallback(callback)
        observer = callback
        Lumicore.updateNetworks(connectivity.networkSnapshot() ?: "[]")
    }

    private fun stopObserving() {
        observer?.let { connectivity.unregisterNetworkCallback(it) }
        observer = null
    }

    private var lastStartId = 0 // guarded by the service monitor
    private var session: Session? = null // worker only
    private var sessionStartId = 0 // includes duplicate START commands

    private inner class Session : lumicore.VPNListener {
        @Volatile var closed = false

        override fun ended() {
            closed = true
            worker.execute {
                if (session === this) {
                    stopObserving()
                    session = null
                    stopSelfResult(sessionStartId)
                }
            }
        }
    }

    @Synchronized
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastStartId = startId
        when (intent?.action) {
            START -> {
                val notificationFailure = runCatching { showNotification() }.exceptionOrNull()
                worker.execute {
                    sessionStartId = startId
                    if (session?.closed != false) {
                        session = null
                        try {
                            if (notificationFailure != null) throw notificationFailure
                            check(prepare(this) == null) { "VPN permission missing" }
                            stopObserving()
                            observeNetworks()
                            val tun = Builder().setSession("Lumi")
                                .setMtu(1500)
                                .addAddress("172.19.0.1", 30)
                                .addRoute("0.0.0.0", 0)
                                .addDnsServer("1.1.1.1")
                                .addDisallowedApplication(packageName)
                                .establish() ?: error("VPN permission revoked")
                            val next = Session()
                            tun.use {
                                // Go owns the detached FD, including on startup failure.
                                Lumicore.start(filesDir.absolutePath, it.detachFd().toLong(), next)
                            }
                            session = next
                        } catch (e: Exception) {
                            stopObserving()
                            Log.e("LumiVPN", "VPN startup failed: " + e.javaClass.simpleName)
                            Lumicore.reportVPNError(e.message?.takeIf { it.isNotBlank() } ?: e.javaClass.simpleName)
                            Handler(Looper.getMainLooper()).post {
                                Toast.makeText(applicationContext, "VPN 启动失败，请在仪表查看详情", Toast.LENGTH_LONG).show()
                            }
                            stopSelfResult(startId)
                        }
                    }
                }
            }
            STOP -> worker.execute {
                shutdown()
                stopSelfResult(startId)
            }
            else -> worker.execute {
                sessionStartId = startId
                if (session == null) stopSelfResult(startId)
            }
        }
        return START_NOT_STICKY
    }

    private fun shutdown() {
        stopObserving()
        val current = session ?: return
        session = null
        if (current.closed) return
        try {
            Lumicore.stop()
        } catch (e: Exception) {
            Log.e("LumiVPN", "VPN shutdown failed", e)
        }
    }

    // onRevoke can run on a Binder thread. Order it with START/STOP and
    // never let the default unconditional stopSelf() cancel a newer START.
    @Synchronized
    override fun onRevoke() {
        val revokedId = lastStartId
        worker.execute {
            shutdown()
            stopSelfResult(revokedId)
        }
    }

    override fun onDestroy() {
        worker.execute { shutdown() }
        super.onDestroy()
    }

    private fun showNotification() {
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
        startForeground(9091, builder.setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Lumi VPN").setContentText("VPN 服务正在运行")
            .setOngoing(true).build())
    }
}
