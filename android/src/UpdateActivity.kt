package io.github.xiaoyumuxi.lumi

import android.app.Activity
import android.app.AlertDialog
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.util.Log
import android.widget.Toast
import java.io.File

/** Where the Rust mobile core stages a verified APK. */
internal fun stagedApk(context: Context) = File(context.filesDir, "update/Lumi.apk")

/**
 * Opened by the UI as lumi://update/install after the core has downloaded and
 * digest-checked the next APK. Installs only that fixed file, and only when it
 * is a newer build of this package signed by the same key.
 */
class UpdateActivity : Activity() {
    companion object {
        // A single producer, including while the APK is being validated and
        // before the installer publishes its first session.
        private val preparing = java.util.concurrent.atomic.AtomicBoolean(false)
    }

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        if (state != null) return finish()
        if (intent.action != Intent.ACTION_VIEW || intent.dataString != "lumi://update/install") return finish()
        if (preparing.get()) return finish()
        if (Build.VERSION.SDK_INT >= 26 && !packageManager.canRequestPackageInstalls()) {
            try {
                startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:$packageName")))
                Toast.makeText(this, "请允许 Lumi 安装应用，然后返回点「立即安装」", Toast.LENGTH_LONG).show()
            } catch (_: android.content.ActivityNotFoundException) {
                return explain("无法打开授权页面，请在系统设置中允许 Lumi 安装未知应用，然后返回点「立即安装」。")
            }
            return finish()
        }
        if (!preparing.compareAndSet(false, true)) return finish()
        val label = android.widget.TextView(this).apply {
            text = "正在准备安装包…"
            gravity = android.view.Gravity.CENTER
        }
        setContentView(label)
        Thread({
            val problem = try {
                prepareInstall()
            } catch (e: Exception) {
                Log.e("LumiUpdate", "install failed", e)
                "无法启动安装，请重试。"
            } finally {
                preparing.set(false)
            }
            runOnUiThread {
                if (problem == null) finish()
                else if (isDestroyed || isFinishing) {
                    Toast.makeText(applicationContext, problem, Toast.LENGTH_LONG).show()
                } else explain(problem)
            }
        }, "lumi-apk-stage").start()
    }

    private fun prepareInstall(): String? {
        val installer = packageManager.packageInstaller
        for (entry in installer.mySessions) {
            if (entry.appPackageName != packageName) continue
            // A sealed session is already being processed or waiting for
            // consent. An unsealed inactive one survived a process death.
            if (entry.isActive || (Build.VERSION.SDK_INT >= 26 && entry.isSealed)) return null
            if (Build.VERSION.SDK_INT >= 26) installer.abandonSession(entry.sessionId)
            else return null
        }
        val apk = stagedApk(this)
        if (!apk.isFile) return "没有已下载的更新，请在设置中重新检查更新。"
        check(apk)?.let { return it }
        install(apk)
        return null
    }

    private fun explain(message: String) {
        AlertDialog.Builder(this)
            .setTitle("Lumi 更新")
            .setMessage(message)
            .setPositiveButton("知道了") { _, _ -> finish() }
            .setOnCancelListener { finish() }
            .show()
    }

    /** Returns a user-facing reason when the staged APK must not be installed. */
    private fun check(apk: File): String? {
        val pm = packageManager
        @Suppress("DEPRECATION")
        val flags = if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES
        else PackageManager.GET_SIGNATURES
        val next = pm.getPackageArchiveInfo(apk.path, flags) ?: return "更新包无法解析，请重新下载。"
        val current = pm.getPackageInfo(packageName, flags)
        if (next.packageName != packageName) return "更新包不属于 Lumi，已拒绝安装。"
        if (versionCode(next) <= versionCode(current)) return "更新包不比当前版本新，无需安装。"
        // Some releases cannot read archive signers; the installer still enforces them.
        val nextSigners = signers(next)
        if (nextSigners.isNotEmpty() && nextSigners != signers(current)) {
            return "新版本的签名与当前安装的 Lumi 不同（本地调试包或早期版本使用了不同签名），无法覆盖安装。\n\n" +
                "请先导出备份，卸载当前 Lumi 后安装正式版；此后的正式版即可直接在应用内增量更新。"
        }
        return null
    }

    @Suppress("DEPRECATION")
    private fun versionCode(info: PackageInfo): Long =
        if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()

    @Suppress("DEPRECATION")
    private fun signers(info: PackageInfo): Set<String> {
        val sigs = if (Build.VERSION.SDK_INT >= 28) info.signingInfo?.apkContentsSigners else info.signatures
        return sigs.orEmpty().map { it.toCharsString() }.toSet()
    }

    private fun install(apk: File) {
        val installer = packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        params.setAppPackageName(packageName)
        if (Build.VERSION.SDK_INT >= 31) {
            params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
        }
        val id = installer.createSession(params)
        try {
            installer.openSession(id).use { session ->
                apk.inputStream().use { input ->
                    session.openWrite("Lumi.apk", 0, apk.length()).use { out ->
                        input.copyTo(out)
                        session.fsync(out)
                    }
                }
                val callback = Intent(this, UpdateStatusReceiver::class.java)
                val mutable = if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0
                val pending = PendingIntent.getBroadcast(
                    this, id, callback,
                    PendingIntent.FLAG_UPDATE_CURRENT or mutable
                )
                session.commit(pending.intentSender)
            }
        } catch (e: Exception) {
            installer.abandonSession(id)
            throw e
        }
    }
}

/** Not exported: only our own PendingIntent, sent by the package installer, reaches it. */
class UpdateStatusReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        when (val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                @Suppress("DEPRECATION")
                val confirm = if (Build.VERSION.SDK_INT >= 33)
                    intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                else intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                confirm?.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)?.let(context::startActivity)
            }
            PackageInstaller.STATUS_SUCCESS -> stagedApk(context).delete()
            PackageInstaller.STATUS_FAILURE_ABORTED -> Unit
            else -> {
                val msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: "status $status"
                Log.e("LumiUpdate", "install failed: $msg")
                Toast.makeText(context, "Lumi 更新安装失败：$msg", Toast.LENGTH_LONG).show()
            }
        }
    }
}
