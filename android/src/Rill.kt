package io.github.xiaoyumuxi.lumi

/** No Go runtime: JNI is resolved directly from the packaged Rust cdylib. */
internal object Rill {
    init { System.loadLibrary("lumi_mobile") }
    @JvmStatic external fun previewSubscription(input: String): String
    @JvmStatic external fun selectSubscription(path: String, payload: String, name: String)
    @JvmStatic external fun start(path: String, fd: Int)
    @JvmStatic external fun stop()
}
