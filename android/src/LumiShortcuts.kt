package io.github.xiaoyumuxi.lumi

import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.pm.ShortcutInfo
import android.content.pm.ShortcutManager
import android.database.Cursor
import android.graphics.drawable.Icon
import android.net.Uri
import android.os.Build

/**
 * Registers Android home-screen long-press app shortcuts (API 25+) so users
 * can toggle Lumi VPN or import subscriptions directly from the launcher icon.
 */
internal object LumiShortcuts {
    fun sync(context: Context) {
        if (Build.VERSION.SDK_INT < 25) return
        val app = context.applicationContext ?: context
        runCatching {
            val mgr = app.getSystemService(ShortcutManager::class.java) ?: return
            val running = LumiVpnService.activeRunning
            val toggleAction = if (running) "lumi://vpn/stop" else "lumi://vpn/start"
            val toggleShort = if (running) "断开 VPN" else "连接 VPN"
            val toggleLong = if (running) "断开 Lumi VPN" else "连接 Lumi VPN"

            val toggle = ShortcutInfo.Builder(app, "lumi_toggle_vpn")
                .setShortLabel(toggleShort)
                .setLongLabel(toggleLong)
                .setIcon(
                    Icon.createWithResource(
                        app,
                        if (running) android.R.drawable.ic_media_pause else android.R.drawable.ic_media_play
                    )
                )
                .setIntent(
                    Intent(Intent.ACTION_VIEW, Uri.parse(toggleAction))
                        .setClass(app, VpnActivity::class.java)
                )
                .setRank(0)
                .build()

            val setup = ShortcutInfo.Builder(app, "lumi_import_profile")
                .setShortLabel("导入订阅")
                .setLongLabel("导入订阅或配置文件")
                .setIcon(Icon.createWithResource(app, android.R.drawable.ic_menu_add))
                .setIntent(
                    Intent(Intent.ACTION_VIEW, Uri.parse("lumi://vpn/setup"))
                        .setClass(app, SetupActivity::class.java)
                )
                .setRank(1)
                .build()

            mgr.dynamicShortcuts = listOf(toggle, setup)
        }
    }
}

/**
 * Lightweight startup hook that registers dynamic launcher shortcuts as soon as
 * the app process starts, without modifying the NSH launcher Activity.
 */
class LumiInitProvider : ContentProvider() {
    override fun onCreate(): Boolean {
        context?.let { ctx ->
            LumiShortcuts.sync(ctx)
            runCatching {
                val app = ctx.applicationContext ?: ctx
                @Suppress("DEPRECATION")
                val pkg = app.packageManager.getPackageInfo(app.packageName, 0)
                val version = pkg.versionName ?: ""
                val apkPath = app.applicationInfo?.sourceDir ?: ""
                val nativeDir = app.applicationInfo?.nativeLibraryDir ?: ""
                nativeCall {
                    if (nativeDir.isNotEmpty()) Rill.setNativeLibDir(nativeDir)
                    Rill.setAppInfo(version, apkPath)
                }
            }
        }
        return true
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?
    ): Cursor? = null

    override fun getType(uri: Uri): String? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0
    override fun update(
        uri: Uri,
        values: ContentValues?,
        selection: String?,
        selectionArgs: Array<out String>?
    ): Int = 0
}
