package io.github.xiaoyumuxi.lumi

import android.app.*
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.util.Log
import lumicore.Lumicore
import java.util.concurrent.Executors

class LumiVpnService : VpnService() {
    companion object {
        const val START = "io.github.xiaoyumuxi.lumi.START"
        const val STOP = "io.github.xiaoyumuxi.lumi.STOP"
        private const val CHANNEL = "lumi_vpn"
        // Serialize native calls even across service recreation.
        private val worker = Executors.newSingleThreadExecutor()
    }

    private var running = false // worker only

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            START -> {
                try {
                    showNotification()
                } catch (e: RuntimeException) {
                    Log.e("LumiVPN", "Cannot enter foreground", e)
                    stopSelfResult(startId)
                    return START_NOT_STICKY
                }
                worker.execute {
                    if (!running) {
                        try {
                            check(prepare(this) == null) { "VPN permission missing" }
                            val tun = Builder().setSession("Lumi")
                                .setMtu(1500)
                                .addAddress("172.19.0.1", 30)
                                .addRoute("0.0.0.0", 0)
                                .addDnsServer("1.1.1.1")
                                .addDisallowedApplication(packageName)
                                .establish() ?: error("VPN permission revoked")
                            tun.use {
                                // Go owns the detached FD, including on startup failure.
                                Lumicore.start(filesDir.absolutePath, it.detachFd().toLong())
                            }
                            running = true
                        } catch (e: Exception) {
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
        if (!running) return
        try {
            Lumicore.stop()
            running = false
        } catch (e: Exception) {
            Log.e("LumiVPN", "VPN shutdown failed", e)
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

    private fun showNotification() {
        val builder = if (Build.VERSION.SDK_INT >= 26) {
                                // Inherit metering from the underlying network on Android 10+.
                                .apply { if (Build.VERSION.SDK_INT >= 29) setMetered(false) }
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
