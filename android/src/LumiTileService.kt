package io.github.xiaoyumuxi.lumi

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

/**
 * Quick Settings tile in the Android notification shade for one-tap Lumi VPN
 * connect/disconnect.
 */
class LumiTileService : TileService() {
    companion object {
        fun requestSync(context: Context) {
            runCatching {
                requestListeningState(
                    context.applicationContext,
                    ComponentName(context.applicationContext, LumiTileService::class.java)
                )
            }
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        if (LumiVpnService.activeRunning) {
            val stopIntent = Intent(this, LumiVpnService::class.java).apply {
                action = LumiVpnService.STOP
            }
            runCatching { startService(stopIntent) }
            updateTileVisual(false)
            return
        }

        // If VPN consent is already granted, start the VPN service directly
        // without opening a dialog. Otherwise launch VpnActivity to request it.
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent == null) {
            val startIntent = Intent(this, LumiVpnService::class.java).apply {
                action = LumiVpnService.START
            }
            runCatching {
                if (Build.VERSION.SDK_INT >= 26) startForegroundService(startIntent)
                else startService(startIntent)
            }
            updateTileVisual(true)
        } else {
            val authIntent = Intent(this, VpnActivity::class.java).apply {
                action = Intent.ACTION_VIEW
                data = Uri.parse("lumi://vpn/start")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            if (Build.VERSION.SDK_INT >= 34) {
                val pi = PendingIntent.getActivity(
                    this,
                    1001,
                    authIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(authIntent)
            }
        }
    }

    private fun refreshTile() {
        updateTileVisual(LumiVpnService.activeRunning)
    }

    private fun updateTileVisual(running: Boolean) {
        val tile = qsTile ?: return
        tile.label = "Lumi VPN"
        tile.state = if (running) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        if (Build.VERSION.SDK_INT >= 29) {
            tile.subtitle = if (running) "运行中" else "未连接"
        }
        tile.updateTile()
    }
}
