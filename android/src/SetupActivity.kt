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

        private fun parse(input: String): Preview {
            val text = input.trim()
            require(text.isNotEmpty() && text.toByteArray().size <= LIMIT)
            require(!text.startsWith("http://", ignoreCase = true))
            val report = nativeCall { Rill.previewSubscription(text) }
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
            return Preview(report, names.toList(), json.optJSONArray("warnings")?.length() ?: 0, skipped)
        }
    }

    private class Skipped(val name: String, val protocol: String, val reason: String)
    private class Row(val name: String, val detail: String, val accepted: Boolean)
    private class Preview(val report: String, val names: List<String>, val warnings: Int, val skipped: List<Skipped>)

    // Retain only in memory across configuration changes. No Bundle or disk cache.
    private class Session {
        var preview: Preview? = null
        var selected: String? = null
        var query = ""
        var error: String? = null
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
            val id = ++generation
            error = null
            task = previews.submit {
                val result = try { parse(source()) } catch (_: Exception) { null }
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
    private val accent by lazy { color("#006C62", "#73DFCC") }
    private val tint by lazy { color("#D6F4ED", "#16443E") }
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
            else -> showNodes(preview)
        }
    }

    private fun showInput() {
        val body = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        page.item(ScrollView(this).apply { addView(body) })
        body.item(label("添加订阅", 28, ink, true), 14)
        body.item(label("粘贴服务商给的订阅链接，或 Clash / sing-box 配置内容。", 15, muted), 8)
        val input = field("https://…").apply {
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or InputType.TYPE_TEXT_VARIATION_PASSWORD
            if (Build.VERSION.SDK_INT >= 26) imeOptions = imeOptions or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
            transformationMethod = android.text.method.PasswordTransformationMethod.getInstance()
            typeface = Typeface.DEFAULT
            gravity = Gravity.TOP or Gravity.START
            setLines(if (compact) 3 else 6)
        }
        draft = input
        body.item(input, 20)
        body.item(CheckBox(this).apply {
            text = "显示输入内容"
            textSize = 14f
            minHeight = dp(48)
            setTextColor(muted)
            buttonTintList = android.content.res.ColorStateList.valueOf(accent)
            setOnCheckedChangeListener { _, shown ->
                val cursor = input.selectionEnd
                input.transformationMethod =
                    if (shown) null else android.text.method.PasswordTransformationMethod.getInstance()
                input.setSelection(cursor.coerceIn(0, input.text.length))
            }
        }, 4)
        body.item(label("订阅链接等同于密码，只保存在 Lumi 的私有目录里，用来更新订阅。订阅自带的分流规则不会导入。", 13, muted), 4)
        val error = errorLabel()
        body.item(error, 10)
        body.item(button("下一步") {
            val text = input.text.toString()
            if (text.isBlank() || text.trimStart().startsWith("http://", true)) {
                error.text = if (text.isBlank()) "请先粘贴订阅链接或配置内容。" else "http:// 链接不安全，请使用 https:// 开头的链接。"
                error.visibility = View.VISIBLE
            } else {
                hideKeyboard()
                input.text.clear()
                session.load { text }
            }
        }, 18)
        body.item(button("从文件导入", false) {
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
        header.addView(label("选择节点", if (compact) 17 else 21, ink, true), LinearLayout.LayoutParams(0, -2, 1f))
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
        val connect = button(if (LumiVpnService.activeRunning) "保存并使用" else "保存并连接") {
            val name = session.selected ?: return@button
            hideKeyboard()
            session.select(filesDir.absolutePath, preview.report, name)
        }
        page.item(connect, if (compact) 2 else 10)
        fun updateSelection() {
            chosen.text = session.selected?.let { "已选择：$it" } ?: "请点选一个节点"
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
        setTextColor(if (primary) color("#FFFFFF", "#003730") else accent)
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
