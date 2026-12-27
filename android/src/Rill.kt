package io.github.xiaoyumuxi.lumi

/** No Go runtime: JNI is resolved directly from the packaged Rust cdylib. */
internal object Rill {
    init { System.loadLibrary("lumi_mobile") }
    @JvmStatic external fun previewSubscription(input: String, timeoutSeconds: Int): String
    @JvmStatic external fun selectSubscription(path: String, report: String, name: String)
    @JvmStatic external fun start(path: String, fd: Int)
    @JvmStatic external fun stop()
    @JvmStatic external fun setNativeLibDir(dir: String)
    @JvmStatic external fun setAppInfo(version: String, apkPath: String)
    @JvmStatic external fun updateNetworks(snapshot: String)
    @JvmStatic external fun networkChanged(offline: Boolean)

    @Volatile var onHealth: ((String) -> Unit)? = null
    @JvmStatic fun healthChanged(message: String) { onHealth?.invoke(message) }
}

// Class initialization and native method resolution may throw LinkageError,
// which is not an Exception. Route those failures through normal UI cleanup.
internal inline fun <T> nativeCall(block: () -> T): T = try {
    block()
} catch (_: LinkageError) {
    throw IllegalStateException("Lumi native library unavailable")
}
