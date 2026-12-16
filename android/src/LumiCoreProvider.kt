package io.github.xiaoyumuxi.lumi

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import android.util.Log
import lumicore.Lumicore
import java.util.concurrent.Executors

/** Serializes every native call, across service and provider instances. */
internal object LumiCore {
    val worker = Executors.newSingleThreadExecutor()
}

/**
 * Starts the control API when the app process starts, before any Activity,
 * so the UI can manage profiles and settings while the VPN is disconnected.
 */
class LumiCoreProvider : ContentProvider() {
    override fun onCreate(): Boolean {
        val ctx = context ?: return false
        val dir = ctx.filesDir.absolutePath
        val apk = ctx.applicationInfo.sourceDir ?: ""
        LumiCore.worker.execute {
            // A staged APK from an earlier session is either installed or stale.
            stagedApk(ctx).parentFile?.deleteRecursively()
            try {
                Lumicore.serve(dir, apk)
            } catch (e: Exception) {
                Log.e("LumiCore", "control API startup failed", e)
            }
        }
        return true
    }

    override fun query(uri: Uri, projection: Array<out String>?, selection: String?,
                       selectionArgs: Array<out String>?, sortOrder: String?): Cursor? = null
    override fun getType(uri: Uri): String? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0
    override fun update(uri: Uri, values: ContentValues?, selection: String?,
                        selectionArgs: Array<out String>?): Int = 0
}
