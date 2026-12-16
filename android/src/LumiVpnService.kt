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

    private var running = false // worker only

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            START -> {
                showNotification()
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
                            val reason = e.message ?: e.javaClass.simpleName
                            Handler(Looper.getMainLooper()).post {
                                Toast.makeText(applicationContext, "Lumi VPN 启动失败：$reason", Toast.LENGTH_LONG).show()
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
