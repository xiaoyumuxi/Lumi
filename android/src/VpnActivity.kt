package io.github.xiaoyumuxi.lumi

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast

class VpnActivity : Activity() {
    private var waiting = false

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        val start = when (intent.dataString) {
            "lumi://vpn/start" -> true
            "lumi://vpn/stop" -> false
            else -> return finish()
        }
        if (intent.action != Intent.ACTION_VIEW) return finish()
        waiting = state?.getBoolean("waiting") == true
        if (waiting) return

        val dialog = AlertDialog.Builder(this)
            .setTitle("Lumi VPN")
            .setMessage(if (start) "允许 Lumi 接管设备的 IPv4 流量吗？" else "确认断开 Lumi VPN 吗？")
            .setNegativeButton("取消") { _, _ -> finish() }
            .setOnCancelListener { finish() }
            .setPositiveButton(if (start) "连接" else "断开") { _, _ ->
                if (start) {
                    val permission = VpnService.prepare(this)
                    if (permission != null) {
                        waiting = true
                        startActivityForResult(permission, 1)
                    } else dispatch(true)
                } else dispatch(false)
            }.show()
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).filterTouchesWhenObscured = true
    }

    override fun onSaveInstanceState(state: Bundle) {
        state.putBoolean("waiting", waiting)
        super.onSaveInstanceState(state)
    }

    override fun onActivityResult(request: Int, result: Int, data: Intent?) {
        super.onActivityResult(request, result, data)
        if (waiting && request == 1 && result == RESULT_OK && VpnService.prepare(this) == null) {
            dispatch(true)
        } else finish()
    }

    private fun dispatch(start: Boolean) {
        val service = Intent(this, LumiVpnService::class.java).apply {
            action = if (start) LumiVpnService.START else LumiVpnService.STOP
        }
        try {
            if (start && Build.VERSION.SDK_INT >= 26) startForegroundService(service)
            else startService(service)
        } catch (e: RuntimeException) {
            if (start) LumiCore.worker.execute {
                lumicore.Lumicore.reportVPNError("启动 VPN 服务失败：" + e.javaClass.simpleName)
            }
            Toast.makeText(this, "无法操作 Lumi VPN", Toast.LENGTH_LONG).show()
        }
        finish()
    }
}
