package io.github.xiaoyumuxi.lumi

import android.app.Activity
import android.content.ContentResolver
import android.content.Intent
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.text.Editable
import android.text.InputType
import android.text.TextUtils
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowInsets
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.*
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.util.concurrent.Executors
import java.util.concurrent.Future

class SetupActivity : Activity() {
    companion object {
        private const val PICK = 1
        private const val LIMIT = 1024 * 1024
        private val previews = Executors.newFixedThreadPool(2)
        private val writes = Executors.newSingleThreadExecutor()
        private val main = Handler(Looper.getMainLooper())

        private fun readConfig(resolver: ContentResolver, uri: Uri): String {
            require(uri.scheme == ContentResolver.SCHEME_CONTENT)
            return checkNotNull(resolver.openInputStream(uri)).use { stream ->
                val bytes = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                while (true) {
                    val n = stream.read(buffer)
                    if (n < 0) break
                    require(n > 0 && bytes.size() + n <= LIMIT)
                    bytes.write(buffer, 0, n)
                }
                bytes.toString("UTF-8").removePrefix("\uFEFF")
            }
        }

        private fun parse(input: String, options: Options): Preview {
            val text = input.trim()
            require(text.isNotEmpty() && text.toByteArray().size <= LIMIT)
            require(!text.startsWith("http://", ignoreCase = true))
            val report = nativeCall { Rill.previewSubscription(text, options.timeout) }
            val json = JSONObject(report)
            val payload = json.get("payload") as String
            val array = json.getJSONArray("names")
            val names = LinkedHashSet<String>()
            for (i in 0 until array.length()) {
                val name = array.get(i) as String
                if (name.isNotBlank()) names.add(name)
            }
            require(payload.isNotBlank() && names.isNotEmpty())
            val skippedArray = json.optJSONArray("skipped")
            val skipped = ArrayList<Skipped>()
            if (skippedArray != null) {
                for (i in 0 until skippedArray.length()) {
                    val item = skippedArray.optJSONObject(i) ?: continue
                    skipped.add(Skipped(
                        item.optString("name").ifBlank { "未命名节点" },
                        item.optString("protocol"),
                        item.optString("reason").ifBlank { "不支持" }
                    ))
                }
            }
            json.put("profileName", options.name).put("description", options.description)
                .put("timeoutSeconds", options.timeout).put("intervalMinutes", options.minutes)
            return Preview(json.toString(), names.toList(), json.optJSONArray("warnings")?.length() ?: 0, skipped)
        }
    }

    private data class Options(val name: String = "", val description: String = "", val timeout: Int = 15, val minutes: Int = 0)
    private class Skipped(val name: String, val protocol: String, val reason: String)
    private class Row(val name: String, val detail: String, val accepted: Boolean)
    private class Preview(val report: String, val names: List<String>, val warnings: Int, val skipped: List<Skipped>)

    // Retain only in memory across configuration changes. No Bundle or disk cache.
    private class Session {
        var preview: Preview? = null
        var selected: String? = null
        var query = ""
        var error: String? = null
        var options = Options()
        var remote = true
        var ready = false
        var refresh: (() -> Unit)? = null
        var task: Future<*>? = null
        private var generation = 0

        fun cancel() {
            generation++
            task?.cancel(true)
            task = null
            ready = false
        }

        fun load(source: () -> String) {
            if (task != null) return
            val params = options
            val id = ++generation
            error = null
            task = previews.submit {
                val result = try { parse(source(), params) } catch (_: Exception) { null }
                main.post {
                    if (generation != id) return@post
                    task = null
                    preview = result
                    selected = result?.names?.firstOrNull()
                    if (result == null) error = "没有读到节点。请检查网络，并确认链接或配置完整（文件不超过 1 MB）。"
                    refresh?.invoke()
                }
            }
            refresh?.invoke()
        }

        fun select(path: String, report: String, name: String) {
            if (task != null) return
            val id = ++generation
            error = null
            task = writes.submit {
                val success = try {
                    nativeCall { Rill.selectSubscription(path, report, name) }
                    true
                } catch (_: Exception) { false }
                main.post {
                    if (generation != id) return@post
                    task = null
                    ready = success
                    if (success) preview = null
                    if (!success) error = "这个配置无法使用，原来的配置没有改动。"
                    refresh?.invoke()
                }
            }
            refresh?.invoke()
        }
    }

    private lateinit var session: Session
    private lateinit var page: LinearLayout
    private var draft: EditText? = null
    private val dark by lazy {
        resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES
    }
    private val canvasColor by lazy { color("#F4F6FA", "#101418") }
    private val surface by lazy { color("#FFFFFF", "#1C232A") }
    private val ink by lazy { color("#192635", "#F1F5FA") }
    private val muted by lazy { color("#536579", "#ACBCCC") }
    private val accent by lazy { color("#2355D8", "#9DB8FF") }
    private val tint by lazy { color("#E9EFFF", "#263860") }
    private val compact get() = resources.configuration.screenHeightDp < 500

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        if (intent.action != Intent.ACTION_VIEW || intent.dataString != "lumi://vpn/setup") return finish()
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
        session = lastNonConfigurationInstance as? Session ?: Session()
        val root = FrameLayout(this).apply {
            setBackgroundColor(canvasColor)
            isSaveFromParentEnabled = false
            if (Build.VERSION.SDK_INT >= 26) importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            if (Build.VERSION.SDK_INT >= 30) {
                window.setDecorFitsSystemWindows(false)
                setOnApplyWindowInsetsListener { view, insets ->
                    val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
                    view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
                    insets
                }
                // Applied after setContentView below.
            }
        }
        page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val vertical = dp(if (compact) 4 else 18)
            setPadding(dp(20), vertical, dp(20), vertical)
            isFocusableInTouchMode = true
        }
        root.addView(page, FrameLayout.LayoutParams(dp(620), -1, Gravity.CENTER_HORIZONTAL).apply {
            if (resources.configuration.screenWidthDp <= 620) width = -1
        })
        setContentView(root)
        if (Build.VERSION.SDK_INT >= 30) {
            val light = android.view.WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
                android.view.WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
            root.post { window.insetsController?.setSystemBarsAppearance(if (dark) 0 else light, light) }
        }
        if (Build.VERSION.SDK_INT >= 33) {
            onBackInvokedDispatcher.registerOnBackInvokedCallback(
                android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT
            ) { onBackPressed() }
        }
    }

    override fun onRetainNonConfigurationInstance(): Any? = if (::session.isInitialized) session else null

    override fun onResume() {
        super.onResume()
        if (!::session.isInitialized) return
        session.refresh = ::render
        if (session.ready || session.task != null || session.preview != null || draft == null) render()
    }

    override fun onPause() {
        if (::session.isInitialized) session.refresh = null
        super.onPause()
    }

    override fun onDestroy() {
        if (::session.isInitialized && !isChangingConfigurations) session.cancel()
        super.onDestroy()
    }

    override fun onBackPressed() {
        if (!::session.isInitialized) return finish()
        // Cancelling a Future cannot roll back an in-progress native commit.
        if (session.task != null && session.preview != null) return
        if (session.task != null || session.preview != null) {
            session.cancel()
            session.preview = null
            session.selected = null
            session.query = ""
            session.error = null
            render()
        } else finish()
    }

    private fun render() {
        if (isFinishing || isDestroyed) return
        if (session.ready && session.refresh != null) {
            session.ready = false
            // The running VPN has already taken the new subscription.
            if (LumiVpnService.activeRunning) return finish()
            try {
                startActivity(Intent(this, VpnActivity::class.java).apply {
                    action = Intent.ACTION_VIEW
                    data = Uri.parse("lumi://vpn/start")
                })
                return finish()
            } catch (_: RuntimeException) {
                session.error = "无法打开 VPN 确认界面，请重试。"
            }
        }
        draft = null
        page.removeAllViews()
        page.requestFocus()
        val preview = session.preview
        when {
            session.task != null || session.ready -> {
                page.addView(ProgressBar(this), LinearLayout.LayoutParams(-2, 0, 1f).apply { gravity = Gravity.CENTER })
                page.item(label(if (preview == null) "正在读取节点…" else "正在保存…", 17).apply { gravity = Gravity.CENTER })
                if (preview == null) page.item(button("返回", false) { onBackPressed() }, 12)
            }
            preview == null -> showInput()
            preview.warnings > 0 || preview.skipped.isNotEmpty() || session.error != null -> showNodes(preview)
            else -> session.select(filesDir.absolutePath, preview.report, preview.names.first())
        }
    }

    private fun showInput() {
        val body = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        page.item(ScrollView(this).apply { addView(body) })
        body.item(label("添加订阅", 22, ink, true), 6)
        val modes = LinearLayout(this)
        val name = field("名称（选填）").apply { setSingleLine(); setText(session.options.name) }
        val description = field("描述（选填）").apply { setSingleLine(); setText(session.options.description) }
        val input = field("https://…").apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or
                InputType.TYPE_TEXT_VARIATION_PASSWORD or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            typeface = Typeface.DEFAULT
            minLines = 1
            maxLines = 5
        }
        draft = input
        val timing = LinearLayout(this)
        fun number(hint: String, n: Int) = field(hint).apply {
            inputType = InputType.TYPE_CLASS_NUMBER
            if (n > 0) setText(n.toString())
        }
        val timeout = number("15", session.options.timeout)
        val minutes = number("0 · 手动", session.options.minutes)
        fun col(labelText: String, entry: EditText) = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            item(label(labelText, 13, muted)); item(entry, 6)
        }
        fun half() = LinearLayout.LayoutParams(0, -2, 1f).apply { marginEnd = dp(6) }
        timing.addView(col("HTTP 超时 · 秒", timeout), half())
        timing.addView(col("更新间隔 · 分钟", minutes), half())
        val error = errorLabel()
        fun snapshot(): Boolean {
            val seconds = timeout.text.toString().ifBlank { "15" }.toIntOrNull() ?: 0
            val interval = minutes.text.toString().ifBlank { "0" }.toIntOrNull() ?: -1
            if (session.remote && (seconds !in 1..120 || interval !in 0..525600)) {
                error.text = "超时 1–120 秒；更新间隔 0–525600 分钟，0 表示手动。"
                error.visibility = View.VISIBLE
                return false
            }
            session.options = Options(name.text.toString().trim(), description.text.toString().trim(),
                if (session.remote) seconds else 15, if (session.remote) interval else 0)
            return true
        }
        val linkRow = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        linkRow.addView(input, LinearLayout.LayoutParams(0, -2, 1f))
        val eye = ImageButton(this).apply {
            setImageResource(android.R.drawable.ic_menu_view)
            setColorFilter(accent); setBackgroundColor(Color.TRANSPARENT)
            contentDescription = "显示或隐藏订阅内容"
            setOnClickListener {
                val pos = input.selectionEnd
                input.transformationMethod = if (input.transformationMethod == null)
                    android.text.method.PasswordTransformationMethod.getInstance() else null
                input.setSelection(pos.coerceIn(0, input.length()))
            }
        }
        linkRow.addView(eye, LinearLayout.LayoutParams(dp(44),dp(48)))
        val copy = ImageButton(this).apply {
            setImageResource(android.R.drawable.ic_menu_save)
            setColorFilter(accent); setBackgroundColor(Color.TRANSPARENT)
            contentDescription = "复制订阅内容"
            setOnClickListener {
                if (input.text.isNotEmpty()) {
                    val clip = android.content.ClipData.newPlainText("Lumi", input.text.toString())
                    if (Build.VERSION.SDK_INT >= 33) clip.description.extras = android.os.PersistableBundle().apply {
                        putBoolean(android.content.ClipDescription.EXTRA_IS_SENSITIVE, true)
                    }
                    getSystemService(android.content.ClipboardManager::class.java).setPrimaryClip(clip)
                }
            }
        }
        linkRow.addView(copy, LinearLayout.LayoutParams(dp(44),dp(48)))
        fun mode(remote: Boolean) {
            session.remote = remote
            input.transformationMethod = android.text.method.PasswordTransformationMethod.getInstance()
            input.hint = if (remote) "订阅链接 · HTTPS" else "粘贴配置文本"
            timing.visibility = if (remote) View.VISIBLE else View.GONE
            modes.removeAllViews()
            modes.addView(button("远程订阅",remote) { mode(true) }, half())
            modes.addView(button("本地配置",!remote) { mode(false) }, half())
        }
        mode(session.remote)
        body.item(modes, 16); body.item(linkRow, 16)
        body.item(name, 12); body.item(description, 12); body.item(timing, 16)
        body.item(error, 8)
        body.item(button("导入全部可用节点") {
            val text = input.text.toString().trim()
            if (!snapshot()) return@button
            if (text.isBlank() || text.startsWith("http://",true) || session.remote != text.startsWith("https://",true)) {
                error.text = if (session.remote) "请粘贴 HTTPS 订阅链接" else "请粘贴配置内容，或从文件导入"
                error.visibility = View.VISIBLE
            } else {
                hideKeyboard()
                session.load { text }
            }
        }, 12)
        body.item(button("从文件导入", false) {
            if (!snapshot()) return@button
            try {
                hideKeyboard()
                startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                    addCategory(Intent.CATEGORY_OPENABLE)
                    type = "*/*"
                }, PICK)
            } catch (_: RuntimeException) {
                error.text = "无法打开文件，请改用粘贴。"
                error.visibility = View.VISIBLE
            }
        }, 10)
    }

    override fun onActivityResult(request: Int, result: Int, data: Intent?) {
        super.onActivityResult(request, result, data)
        if (request != PICK || result != RESULT_OK || !::session.isInitialized || session.task != null || session.preview != null) return
        val uri = data?.data ?: return
        val resolver = applicationContext.contentResolver
        draft?.text?.clear()
        draft = null
        session.load { readConfig(resolver, uri) }
    }

    private fun showNodes(preview: Preview) {
        val header = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        header.addView(label("导入全部节点", if (compact) 17 else 21, ink, true), LinearLayout.LayoutParams(0, -2, 1f))
        header.addView(button("返回", false) { onBackPressed() })
        page.item(header)
        val rows = preview.names.map { Row(it, "", true) } + preview.skipped.map {
            Row(it.name, listOf(it.protocol, it.reason).filter { part -> part.isNotBlank() }.joinToString(" · "), false)
        }
        val search = field("搜索 ${rows.size} 个节点").apply {
            setSingleLine()
            setText(session.query)
            imeOptions = imeOptions or EditorInfo.IME_ACTION_DONE
        }
        page.item(search, if (compact) 2 else 12)
        val list = ListView(this).apply {
            divider = null
            dividerHeight = dp(4)
            isTextFilterEnabled = false
        }
        page.addView(list, LinearLayout.LayoutParams(-1, 0, 1f).apply { topMargin = dp(6) })
        val empty = label("没有匹配的节点，请更换关键词。", 15, muted).apply { gravity = Gravity.CENTER }
        page.addView(empty, LinearLayout.LayoutParams(-1, 0, 1f))
        list.emptyView = empty
        val chosen = label("", 15, ink, true).apply {
            maxLines = 2
            ellipsize = TextUtils.TruncateAt.END
        }
        page.item(chosen, if (compact) 2 else 12)
        page.item(errorLabel(), 4)
        if (preview.warnings > 0 || preview.skipped.isNotEmpty()) {
            val parts = ArrayList<String>()
            if (preview.skipped.isNotEmpty()) parts.add("${preview.skipped.size} 个节点不支持，原因见列表末尾")
            if (preview.warnings > 0) parts.add("${preview.warnings} 项安全警告，可能关闭了证书校验")
            page.item(label(parts.joinToString(" · "), 13, muted))
        }
        val connect = button("导入全部 "+preview.names.size+" 个可用节点") {
            val name = session.selected ?: return@button
            hideKeyboard()
            session.select(filesDir.absolutePath, preview.report, name)
        }
        page.item(connect, if (compact) 2 else 10)
        fun updateSelection() {
            chosen.text = session.selected?.let { "首选节点：$it" } ?: "使用第一个可用节点"
            connect.isEnabled = session.selected != null
            connect.alpha = if (connect.isEnabled) 1f else 0.45f
        }
        var visible = rows
        val adapter = object : BaseAdapter() {
            override fun getCount() = visible.size
            override fun getItem(position: Int) = visible[position]
            override fun getItemId(position: Int) = position.toLong()
            override fun getViewTypeCount() = 2
            override fun getItemViewType(position: Int) = if (visible[position].accepted) 0 else 1
            override fun getView(position: Int, recycled: View?, parent: ViewGroup): View {
                val row = getItem(position)
                if (!row.accepted) {
                    return (recycled as? TextView ?: TextView(this@SetupActivity).apply {
                        isClickable = false
                        isFocusable = false
                        minHeight = dp(52)
                        setPadding(dp(10), dp(8), dp(10), dp(8))
                        textSize = 13f
                        setTextColor(muted)
                    }).apply {
                        text = if (row.detail.isEmpty()) row.name else "${row.name}\n${row.detail}"
                        background = rounded(surface)
                    }
                }
                val checked = session.selected == row.name
                return (recycled as? RadioButton ?: RadioButton(this@SetupActivity).apply {
                    isClickable = false
                    isFocusable = false
                    minHeight = dp(52)
                    setPadding(dp(10), dp(8), dp(10), dp(8))
                    buttonTintList = android.content.res.ColorStateList.valueOf(accent)
                }).apply {
                    text = row.name
                    isChecked = checked
                    setTextColor(if (checked) accent else ink)
                    background = rounded(if (checked) tint else surface)
                }
            }
        }
        list.adapter = adapter
        list.setOnItemClickListener { _, _, position, _ ->
            val row = adapter.getItem(position)
            if (!row.accepted) return@setOnItemClickListener
            hideKeyboard()
            session.selected = row.name
            adapter.notifyDataSetChanged()
            updateSelection()
        }
        fun filter() {
            val key = session.query.trim()
            visible = if (key.isEmpty()) rows else rows.filter {
                it.name.contains(key, true) || it.detail.contains(key, true)
            }
            adapter.notifyDataSetChanged()
            list.setSelection(0)
        }
        search.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun afterTextChanged(s: Editable?) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                session.query = s.toString()
                filter()
            }
        })
        filter()
        updateSelection()
    }

    private fun hideKeyboard() {
        (getSystemService(INPUT_METHOD_SERVICE) as InputMethodManager).hideSoftInputFromWindow(page.windowToken, 0)
        page.requestFocus()
    }

    private fun errorLabel() = label(session.error.orEmpty(), 14, color("#B3261E", "#FFB4AB")).apply {
        accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        if (session.error == null) visibility = View.GONE
    }

    private fun field(hintText: String) = EditText(this).apply {
        hint = hintText
        textSize = 16f
        setTextColor(ink)
        setHintTextColor(muted)
        setPadding(dp(14), dp(10), dp(14), dp(10))
        minHeight = dp(48)
        background = rounded(surface)
        isSaveEnabled = false
        if (Build.VERSION.SDK_INT >= 26) imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
    }

    private fun label(value: String, size: Int, tone: Int = ink, bold: Boolean = false) = TextView(this).apply {
        text = value
        textSize = size.toFloat()
        setTextColor(tone)
        if (bold) setTypeface(Typeface.DEFAULT, Typeface.BOLD)
    }

    private fun button(title: String, primary: Boolean = true, click: () -> Unit) = Button(this).apply {
        text = title
        isAllCaps = false
        minHeight = dp(48)
        setPadding(dp(14), dp(6), dp(14), dp(6))
        setTextColor(if (primary) color("#FFFFFF", "#10224B") else accent)
        background = rounded(if (primary) accent else tint)
        filterTouchesWhenObscured = true
        setOnClickListener { click() }
    }

    private fun rounded(tone: Int) = GradientDrawable().apply {
        cornerRadius = dp(14).toFloat()
        setColor(tone)
    }
    private fun LinearLayout.item(view: View, gap: Int = 0) = addView(view, LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(gap) })
    private fun dp(value: Int) = (value * resources.displayMetrics.density + 0.5f).toInt()
    private fun color(light: String, night: String) = Color.parseColor(if (dark) night else light)
}
