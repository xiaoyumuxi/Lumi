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
        if (intent.action == Intent.ACTION_VIEW && intent.dataString == "lumi://vpn/tailscale") {
            val confirm = AlertDialog.Builder(this)
                .setTitle("打开 Tailscale")
                .setMessage("只打开官方应用，不会自动连接。在同一 Android 用户下，连接另一个 VPN 会替换当前 VPN。")
                .setNegativeButton("取消") { _, _ -> finish() }
                .setOnCancelListener { finish() }
                .setPositiveButton("打开") { _, _ ->
                    try {
                        startActivity(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
                            .setPackage("com.tailscale.ipn").addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                    } catch (_: RuntimeException) {
                        Toast.makeText(this, "无法打开 Tailscale，请先安装官方客户端", Toast.LENGTH_LONG).show()
                    }
                    finish()
                }.show()
            confirm.getButton(AlertDialog.BUTTON_POSITIVE).filterTouchesWhenObscured = true
            return
        }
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
            Toast.makeText(this, "无法操作 Lumi VPN：${e.message}", Toast.LENGTH_LONG).show()
        }
        finish()
    }
}
