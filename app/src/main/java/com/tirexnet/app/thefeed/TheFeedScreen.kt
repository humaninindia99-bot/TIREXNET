package com.tirexnet.app.thefeed

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import com.tirexnet.app.ui.Icon
import com.tirexnet.app.ui.IconView
import com.tirexnet.app.ui.Kit
import com.tirexnet.app.ui.Palette
import com.tirexnet.app.ui.dp
import com.tirexnet.app.ui.dpi
import com.tirexnet.app.ui.pressable
import com.tirexnet.app.ui.tv
import org.json.JSONObject
import java.net.URL
import java.util.UUID
import java.util.concurrent.Executors

/**
 * Telegram section: Feed / Mirror / Chat / Telegram / Resolvers / Settings.
 * Original TirexNet UI in the Paper & Burgundy style; experience inspired by
 * TheFeed (MIT, Copyright (c) 2026 Sarto — see Settings > About).
 * All data is real: TirexNet Feed server API, public t.me previews as a
 * mirror fallback, local UDP resolver probes, end-to-end encrypted chat blobs.
 */
class TheFeedScreen(
    ctx: Context,
    private val onImportConfig: (String) -> Unit,
    private val onToast: (String) -> Unit
) : LinearLayout(ctx) {

    private val MATCH = ViewGroup.LayoutParams.MATCH_PARENT
    private val WRAP = ViewGroup.LayoutParams.WRAP_CONTENT
    private val api = TheFeedApi(ctx)
    private val io = Executors.newCachedThreadPool()
    private val main = Handler(Looper.getMainLooper())
    private val imageCache = HashMap<String, Bitmap>()

    private var section = "feed"
    private var status = ""
    private var busy = false
    private var serverChannels: List<FeedChannel> = emptyList()
    private var openChannel: FeedChannel? = null
    private var openMirror = false
    private var chatContact: Pair<String, String>? = null
    private var resolverResults: List<Triple<String, Boolean, Long?>> = emptyList()
    private var metaInfo: JSONObject? = null
    private var telegramInfo: JSONObject? = null
    private var showWebTelegram = false

    private val body = LinearLayout(ctx).apply { orientation = VERTICAL }
    private val scroll = ScrollView(ctx).apply {
        isVerticalScrollBarEnabled = false
        overScrollMode = View.OVER_SCROLL_NEVER
        clipToPadding = false
        isFillViewport = true
    }

    init {
        orientation = VERTICAL
        val col = LinearLayout(ctx).apply {
            orientation = VERTICAL
            setPadding(ctx.dpi(20), ctx.dpi(4), ctx.dpi(20), ctx.dpi(28))
        }
        col.addView(body, LinearLayout.LayoutParams(MATCH, WRAP))
        scroll.addView(col, FrameLayout.LayoutParams(MATCH, WRAP))
        addView(scroll, LinearLayout.LayoutParams(MATCH, 0, 1f))
        rebuild()
        refreshMeta()
        loadFeedChannels()
    }

    private fun lp(w: Int, h: Int, top: Int = 0, bottom: Int = 0, left: Int = 0, right: Int = 0) =
        LinearLayout.LayoutParams(w, h).apply {
            topMargin = context.dpi(top); bottomMargin = context.dpi(bottom)
            leftMargin = context.dpi(left); rightMargin = context.dpi(right)
        }

    private fun runIo(work: () -> Unit, done: (String?) -> Unit) {
        busy = true
        rebuild()
        io.execute {
            var error: String? = null
            try { work() } catch (e: Throwable) { error = e.message ?: e.javaClass.simpleName }
            main.post {
                busy = false
                done(error)
                rebuild()
            }
        }
    }

    private fun copy(label: String, value: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText(label, value))
        onToast("کپی شد.")
    }

    // ============================================================ chrome
    private fun rebuild() {
        body.removeAllViews()
        body.addView(header())
        body.addView(subNav(), lp(MATCH, WRAP, 12))
        if (status.isNotBlank()) {
            body.addView(Kit.noteCard(context, status), lp(MATCH, WRAP, 12))
        }
        if (busy) {
            body.addView(
                Kit.stateView(context, Kit.StateKind.LOADING, "در حال دریافت…", "داده واقعی از سرور TirexNet Feed گرفته می‌شود."),
                lp(MATCH, WRAP, 12)
            )
        }
        when (section) {
            "feed" -> buildFeed()
            "mirror" -> buildMirror()
            "chat" -> buildChat()
            "telegram" -> buildTelegram()
            "resolvers" -> buildResolvers()
            else -> buildSettings()
        }
    }

    private fun header(): View {
        val row = LinearLayout(context).apply {
            orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
        }
        row.addView(Kit.badge(context, Icon.TELEGRAM, Palette.accent, 44), lp(context.dpi(44), context.dpi(44), right = 12))
        val titles = LinearLayout(context).apply { orientation = VERTICAL }
        titles.addView(context.tv("Telegram", 20f, Palette.text, 2))
        val cfg = TheFeedStore.activeConfig(context)
        titles.addView(
            context.tv(
                if (cfg != null) "TheFeed • ${cfg.displayName}" else "TheFeed • فید کانال‌ها، میرور، چت و ریزالور",
                11.5f, Palette.muted, 0
            ), lp(MATCH, WRAP, 3)
        )
        row.addView(titles, LinearLayout.LayoutParams(0, WRAP, 1f))
        row.addView(Kit.iconButton(context, Icon.REFRESH, "Refresh") {
            status = ""
            refreshMeta()
            when (section) {
                "feed" -> loadFeedChannels()
                "chat" -> refreshInbox()
                "telegram" -> loadTelegramStatus()
                else -> rebuild()
            }
        }, lp(context.dpi(44), context.dpi(44)))
        return row
    }

    private fun subNav(): View {
        val items = listOf(
            "feed" to "فید", "mirror" to "میرور", "chat" to "چت",
            "telegram" to "تلگرام", "resolvers" to "ریزالور", "settings" to "تنظیمات"
        )
        val row = LinearLayout(context).apply { orientation = HORIZONTAL }
        for ((key, label) in items) {
            row.addView(Kit.chip(context, label, section == key) {
                section = key
                if (key != "feed" && key != "mirror") openChannel = null
                if (key == "telegram") loadTelegramStatus()
                rebuild()
            }, lp(WRAP, WRAP, right = 8))
        }
        return HorizontalScrollView(context).apply {
            isHorizontalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
            addView(row)
        }
    }

    private fun input(hint: String, value: String = "", multiline: Boolean = false): EditText {
        val et = EditText(context)
        Kit.styleInput(context, et, multiline)
        et.hint = hint
        et.setText(value)
        et.setSingleLine(!multiline)
        if (multiline) { et.minLines = 3; et.gravity = Gravity.TOP }
        et.inputType = if (multiline) InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            else InputType.TYPE_CLASS_TEXT
        return et
    }

    private fun card(title: String, icon: Icon, subtitle: String? = null): Pair<LinearLayout, LinearLayout> {
        val (card, inner) = Kit.card(context, title, icon, Palette.accent, subtitle)
        body.addView(card, lp(MATCH, WRAP, 14))
        return card to inner
    }

    private fun loadImage(url: String, target: ImageView) {
        if (url.isBlank()) { target.visibility = View.GONE; return }
        imageCache[url]?.let { target.setImageBitmap(it); return }
        io.execute {
            val bmp = runCatching {
                URL(url).openStream().use { BitmapFactory.decodeStream(it) }
            }.getOrNull()
            if (bmp != null) main.post {
                imageCache[url] = bmp
                target.setImageBitmap(bmp)
            }
        }
    }

    // ============================================================ feed
    private fun refreshMeta() {
        io.execute {
            val meta = runCatching { api.meta() }.getOrNull()
            if (meta != null) main.post { metaInfo = meta }
        }
    }

    private fun loadFeedChannels() {
        runIo({ serverChannels = api.feedChannels() }) { error ->
            status = when {
                error == null && serverChannels.isNotEmpty() ->
                    "فید از سرور TirexNet Feed خوانده شد (${serverChannels.size} کانال)."
                error == null ->
                    "سرور وصل است ولی هنوز کانالی در فیدش نیست؛ کانال دلخواه را پایین اضافه کن یا از میرور بخوان."
                else ->
                    "سرور فید در دسترس نیست ($error). کانال‌های خودت با پیش‌نمایش عمومی تلگرام خوانده می‌شوند؛ آدرس سرور در تنظیمات قابل تغییر است."
            }
        }
    }

    private fun channelRow(ch: FeedChannel, mirror: Boolean): View {
        val row = LinearLayout(context).apply {
            orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            setPadding(context.dpi(12), context.dpi(10), context.dpi(12), context.dpi(10))
            background = Palette.glass(context, 16f)
            isClickable = true; isFocusable = true
            contentDescription = ch.title
            setOnClickListener { openChannelPosts(ch.username, mirror) }
            pressable(0.98f)
        }
        val avatar = ImageView(context).apply {
            scaleType = ImageView.ScaleType.CENTER_CROP
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL; setColor(Palette.olive)
                setStroke(context.dpi(2), Palette.stroke)
            }
            clipToOutline = true
        }
        row.addView(avatar, lp(context.dpi(44), context.dpi(44), right = 12))
        loadImage(ch.avatarUrl, avatar)
        val texts = LinearLayout(context).apply { orientation = VERTICAL }
        texts.addView(context.tv(ch.title, 14.5f, Palette.text, 2).apply { maxLines = 1 })
        texts.addView(context.tv(
            "@${ch.username}" + if (ch.postCount > 0) " • ${ch.postCount} پست" else "",
            11.5f, Palette.muted, 0
        ).apply { maxLines = 1 }, lp(MATCH, WRAP, 3))
        if (ch.description.isNotBlank()) {
            texts.addView(context.tv(ch.description, 11.5f, Palette.dim, 0).apply {
                maxLines = 2; setLineSpacing(0f, 1.15f)
            }, lp(MATCH, WRAP, 3))
        }
        row.addView(texts, LinearLayout.LayoutParams(0, WRAP, 1f))
        row.addView(IconView(context, Icon.CHEVRON, Palette.dim), lp(context.dpi(18), context.dpi(18)))
        return row
    }

    private fun openChannelPosts(username: String, mirror: Boolean) {
        openMirror = mirror
        runIo({
            openChannel = try {
                api.channelPosts(username, mirror)
            } catch (_: Throwable) {
                TelegramPreview.fetchChannel(username)
            }
        }) { error ->
            status = if (error != null) "کانال خوانده نشد: $error" else ""
        }
    }

    private fun buildFeed() {
        val open = openChannel
        if (open != null && !openMirror) { buildPosts(open, mirror = false); return }
        val (_, inner) = card("کانال‌های فید", Icon.FEED, "کانال‌های فیلترشکن و اخبار از سرور TirexNet Feed")
        val mine = TheFeedStore.channels(context)
        val shown = LinkedHashMap<String, FeedChannel>()
        for (ch in serverChannels) shown[ch.username.lowercase()] = ch
        for (name in mine) {
            if (!shown.containsKey(name.lowercase())) {
                shown[name.lowercase()] = FeedChannel(name, name, "", "", "telegram_public", emptyList(), 0, "")
            }
        }
        if (shown.isEmpty()) {
            inner.addView(Kit.stateView(context, Kit.StateKind.EMPTY, "کانالی نیست",
                "یک کانال عمومی اضافه کن تا پست‌هایش همین‌جا خوانده شود."), lp(MATCH, WRAP, 10))
        }
        for (ch in shown.values) inner.addView(channelRow(ch, mirror = false), lp(MATCH, WRAP, 10))

        val addInput = input("نام کانال عمومی، مثل networkti@")
        inner.addView(addInput, lp(MATCH, context.dpi(52), 14))
        inner.addView(Kit.primaryButton(context, "افزودن کانال به فید") {
            val name = addInput.text.toString().trim().removePrefix("@")
                .substringAfter("t.me/").substringBefore('/')
            if (!name.matches(Regex("[A-Za-z0-9_]{3,64}"))) {
                onToast("نام کانال معتبر نیست."); return@primaryButton
            }
            TheFeedStore.setChannels(context, mine + name)
            status = "کانال @$name به فید اضافه شد."
            rebuild()
        }, lp(MATCH, WRAP, 10))

        val (_, notes) = card("پیام‌های ذخیره‌شده", Icon.FILE, "یادداشت محلی روی همین گوشی")
        val noteInput = input("یادداشت یا لینک مهم…", TheFeedStore.savedNotes(context), multiline = true)
        notes.addView(noteInput, lp(MATCH, WRAP, 10))
        notes.addView(Kit.ghostButton(context, "ذخیره یادداشت") {
            TheFeedStore.setSavedNotes(context, noteInput.text.toString())
            onToast("ذخیره شد.")
        }, lp(MATCH, WRAP, 10))
    }

    private fun buildPosts(ch: FeedChannel, mirror: Boolean) {
        val back = Kit.ghostButton(context, "بازگشت به فهرست کانال‌ها") {
            openChannel = null; rebuild()
        }
        body.addView(back, lp(MATCH, WRAP, 14))
        val (_, inner) = card(ch.title, if (mirror) Icon.MIRROR else Icon.FEED,
            "@${ch.username}" + if (ch.description.isNotBlank()) " • ${ch.description}" else "")
        val search = input("جستجو در پست‌های این کانال…")
        inner.addView(search, lp(MATCH, context.dpi(52), 10))
        val postsBox = LinearLayout(context).apply { orientation = VERTICAL }
        inner.addView(postsBox, lp(MATCH, WRAP, 4))
        fun renderPosts(filter: String) {
            postsBox.removeAllViews()
            val posts = ch.posts.filter {
                filter.isBlank() || it.text.contains(filter, ignoreCase = true)
            }.reversed()
            if (posts.isEmpty()) {
                postsBox.addView(Kit.stateView(context, Kit.StateKind.EMPTY, "پستی نیست",
                    "برای این کانال پستی برنگشت یا جستجو نتیجه‌ای نداشت."), lp(MATCH, WRAP, 10))
            }
            for (post in posts) postsBox.addView(postView(post), lp(MATCH, WRAP, 12))
        }
        renderPosts("")
        search.setOnEditorActionListener { _, _, _ -> renderPosts(search.text.toString().trim()); true }
        inner.addView(Kit.ghostButton(context, "جستجو") {
            renderPosts(search.text.toString().trim())
        }, lp(MATCH, WRAP, 10))
        inner.addView(Kit.ghostButton(context, "باز کردن کانال در تلگرام") {
            openExternal("https://t.me/${ch.username}")
        }, lp(MATCH, WRAP, 10))
    }

    private fun postView(post: FeedPost): View {
        val box = LinearLayout(context).apply {
            orientation = VERTICAL
            setPadding(context.dpi(14), context.dpi(12), context.dpi(14), context.dpi(12))
            background = Palette.glass(context, 16f)
        }
        val meta = listOf(post.date.take(16).replace('T', ' '),
            if (post.views.isNotBlank()) "بازدید ${post.views}" else "")
            .filter { it.isNotBlank() }.joinToString(" • ")
        if (meta.isNotBlank()) box.addView(context.tv(meta, 11f, Palette.dim, 1))
        for ((type, url) in post.media) {
            if (type == "photo") {
                val img = ImageView(context).apply {
                    scaleType = ImageView.ScaleType.CENTER_CROP
                    adjustViewBounds = true
                    background = Palette.glass(context, 12f)
                    isClickable = true
                    contentDescription = "Photo"
                    setOnClickListener { openExternal(url) }
                }
                box.addView(img, lp(MATCH, context.dpi(210), 10))
                loadImage(url, img)
            } else {
                box.addView(Kit.ghostButton(context, "ویدیو را باز کن") { openExternal(url) },
                    lp(MATCH, WRAP, 10))
            }
        }
        if (post.text.isNotBlank()) {
            box.addView(context.tv(post.text, 13.5f, Palette.text, 0).apply {
                setLineSpacing(0f, 1.3f)
                textDirection = View.TEXT_DIRECTION_FIRST_STRONG
            }, lp(MATCH, WRAP, 10))
        }
        if (post.link.isNotBlank()) {
            box.addView(context.tv(post.link, 11f, Palette.accent, 1).apply {
                isClickable = true
                setOnClickListener { openExternal(post.link) }
            }, lp(MATCH, WRAP, 10))
        }
        return box
    }

    // ============================================================ mirror
    private fun buildMirror() {
        val open = openChannel
        if (open != null && openMirror) { buildPosts(open, mirror = true); return }
        val (_, inner) = card("میرور کانال‌ها", Icon.MIRROR,
            "خواندن فقط‌خواندنی هر کانال عمومی تلگرام، بدون لاگین")
        val mine = TheFeedStore.mirrorChannels(context)
        for (name in mine) {
            val ch = serverChannels.firstOrNull { it.username.equals(name, true) }
                ?: FeedChannel(name, name, "", "", "telegram_public", emptyList(), 0, "")
            val row = LinearLayout(context).apply { orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
            row.addView(channelRow(ch, mirror = true), LinearLayout.LayoutParams(0, WRAP, 1f))
            row.addView(Kit.iconButton(context, Icon.TRASH, "Remove $name") {
                TheFeedStore.setMirrorChannels(context, mine - name)
                rebuild()
            }, lp(context.dpi(44), context.dpi(44), left = 8))
            inner.addView(row, lp(MATCH, WRAP, 10))
        }
        val addInput = input("کانال عمومی، مثل thefeedconfig@ یا لینک t.me")
        inner.addView(addInput, lp(MATCH, context.dpi(52), 14))
        inner.addView(Kit.primaryButton(context, "افزودن به میرور و خواندن") {
            val name = addInput.text.toString().trim().removePrefix("@")
                .substringAfter("t.me/").substringBefore('/').substringBefore('?')
            if (!name.matches(Regex("[A-Za-z0-9_]{3,64}"))) {
                onToast("نام کانال معتبر نیست."); return@primaryButton
            }
            TheFeedStore.setMirrorChannels(context, mine + name)
            openChannelPosts(name, mirror = true)
        }, lp(MATCH, WRAP, 10))
    }

    // ============================================================ chat
    private fun buildChat() {
        val contact = chatContact
        if (contact != null) { buildConversation(contact); return }
        val address = TheFeedStore.chatAddress(context)
        val (_, inner) = card("چت رمزنگاری‌شده", Icon.CHAT,
            "پیام‌ها سرتاسری رمز می‌شوند؛ سرور فقط داده مبهم نگه می‌دارد و نمی‌تواند بخواند.")
        inner.addView(Kit.eyebrow(context, "آدرس من"), lp(MATCH, WRAP, 10))
        inner.addView(context.tv(address, 12f, Palette.text, 4).apply {
            setLineSpacing(0f, 1.25f)
        }, lp(MATCH, WRAP, 6))
        inner.addView(Kit.ghostButton(context, "کپی آدرس من") { copy("chat address", address) },
            lp(MATCH, WRAP, 10))
        inner.addView(Kit.noteCard(context,
            "آدرس را خارج از این چت به مخاطب بده. کد بازیابی هویت توست؛ روی هر سروری همان آدرس را می‌سازد. آن را به کسی نده."),
            lp(MATCH, WRAP, 12))
        inner.addView(Kit.ghostButton(context, "کپی کد بازیابی") {
            copy("recovery code", TheFeedStore.recoveryCode(context))
        }, lp(MATCH, WRAP, 10))
        val restore = input("بازیابی هویت با کد بازیابی…")
        inner.addView(restore, lp(MATCH, context.dpi(52), 12))
        inner.addView(Kit.ghostButton(context, "بازیابی این هویت") {
            if (TheFeedStore.setChatSeed(context, restore.text.toString())) {
                status = "هویت بازیابی شد؛ آدرس جدید بالای صفحه است."
            } else onToast("کد بازیابی معتبر نیست.")
            rebuild()
        }, lp(MATCH, WRAP, 10))

        val (_, contactsBox) = card("مخاطب‌ها", Icon.PROFILE)
        val contacts = TheFeedStore.contacts(context)
        if (contacts.isEmpty()) {
            contactsBox.addView(context.tv("هنوز مخاطبی نیست. آدرس چت طرف مقابل را اضافه کن.",
                12.5f, Palette.muted, 0), lp(MATCH, WRAP, 10))
        }
        for ((name, addr) in contacts) {
            val row = LinearLayout(context).apply {
                orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
                setPadding(context.dpi(12), context.dpi(10), context.dpi(12), context.dpi(10))
                background = Palette.glass(context, 16f)
                isClickable = true
                setOnClickListener { chatContact = name to addr; rebuild() }
                pressable(0.98f)
            }
            val texts = LinearLayout(context).apply { orientation = VERTICAL }
            texts.addView(context.tv(name, 14.5f, Palette.text, 2).apply { maxLines = 1 })
            texts.addView(context.tv(addr.take(24) + "…", 11f, Palette.muted, 4).apply { maxLines = 1 },
                lp(MATCH, WRAP, 3))
            row.addView(texts, LinearLayout.LayoutParams(0, WRAP, 1f))
            row.addView(IconView(context, Icon.CHEVRON, Palette.dim), lp(context.dpi(18), context.dpi(18)))
            contactsBox.addView(row, lp(MATCH, WRAP, 10))
        }
        val nameInput = input("نام مخاطب")
        val addrInput = input("آدرس چت مخاطب")
        contactsBox.addView(nameInput, lp(MATCH, context.dpi(52), 14))
        contactsBox.addView(addrInput, lp(MATCH, context.dpi(52), 10))
        contactsBox.addView(Kit.primaryButton(context, "افزودن مخاطب") {
            val addr = addrInput.text.toString().trim()
            val ok = runCatching {
                java.util.Base64.getUrlDecoder()
                    .decode(addr.padEnd((addr.length + 3) / 4 * 4, '=')).size == 32
            }.getOrDefault(false)
            if (!ok) { onToast("آدرس چت معتبر نیست."); return@primaryButton }
            val name = nameInput.text.toString().trim().ifBlank { addr.take(12) }
            TheFeedStore.setContacts(context, contacts + (name to addr))
            rebuild()
        }, lp(MATCH, WRAP, 10))
        contactsBox.addView(Kit.ghostButton(context, "بررسی پیام‌های تازه") { refreshInbox() },
            lp(MATCH, WRAP, 10))
    }

    private fun buildConversation(contact: Pair<String, String>) {
        val (name, addr) = contact
        body.addView(Kit.ghostButton(context, "بازگشت به مخاطب‌ها") {
            chatContact = null; rebuild()
        }, lp(MATCH, WRAP, 14))
        val (_, inner) = card(name, Icon.CHAT,
            "اثر انگشت امنیتی: ${TheFeedCrypto.fingerprint(TheFeedStore.chatSeed(context), addr)} — با دستگاه طرف مقابل مقایسه کن.")
        val history = TheFeedStore.chatHistory(context, addr)
        if (history.length() == 0) {
            inner.addView(context.tv("هنوز پیامی نیست. اولین پیام را بفرست.",
                12.5f, Palette.muted, 0), lp(MATCH, WRAP, 10))
        }
        for (i in 0 until history.length()) {
            val o = history.optJSONObject(i) ?: continue
            val mine = o.optBoolean("mine")
            val bubble = LinearLayout(context).apply {
                orientation = VERTICAL
                setPadding(context.dpi(12), context.dpi(9), context.dpi(12), context.dpi(9))
                background = if (mine) Palette.accentFill(context, 16f) else Palette.glass(context, 16f)
            }
            bubble.addView(context.tv(o.optString("text"), 13.5f,
                if (mine) Palette.onPrimary else Palette.text, 0).apply {
                setLineSpacing(0f, 1.3f)
                textDirection = View.TEXT_DIRECTION_FIRST_STRONG
            })
            val row = LinearLayout(context).apply {
                orientation = HORIZONTAL
                gravity = if (mine) Gravity.END else Gravity.START
            }
            row.addView(bubble, LinearLayout.LayoutParams(WRAP, WRAP).apply {
                width = (resources.displayMetrics.widthPixels * 0.72f).toInt()
            })
            inner.addView(row, lp(MATCH, WRAP, 10))
        }
        val msgInput = input("پیام…", multiline = true)
        inner.addView(msgInput, lp(MATCH, WRAP, 14))
        inner.addView(Kit.primaryButton(context, "ارسال رمزنگاری‌شده") {
            val text = msgInput.text.toString().trim()
            if (text.isBlank()) return@primaryButton
            val id = UUID.randomUUID().toString().replace("-", "")
            runIo({
                val blob = TheFeedCrypto.encrypt(TheFeedStore.chatSeed(context), addr, text)
                api.chatSend(TheFeedStore.chatAddress(context), addr, blob, id)
                TheFeedStore.appendChat(context, addr, true, text, System.currentTimeMillis() / 1000, id)
            }) { error ->
                status = if (error != null) "ارسال نشد: $error" else "پیام روی سرور ذخیره شد (✓)."
            }
        }, lp(MATCH, WRAP, 10))
        inner.addView(Kit.ghostButton(context, "دریافت پیام‌های تازه") { refreshInbox() },
            lp(MATCH, WRAP, 10))
        inner.addView(Kit.ghostButton(context, "مسدود کردن این مخاطب") {
            TheFeedStore.setContacts(context,
                TheFeedStore.contacts(context).filter { it.second != addr })
            chatContact = null
            status = "مخاطب حذف شد؛ پیام تازه‌ای از او در فهرست نمی‌بینی."
            rebuild()
        }, lp(MATCH, WRAP, 10))
    }

    private fun refreshInbox() {
        runIo({
            val address = TheFeedStore.chatAddress(context)
            val messages = api.chatInbox(address, TheFeedStore.chatSince(context))
            val ackIds = ArrayList<String>()
            var newest = TheFeedStore.chatSince(context)
            for (i in 0 until messages.length()) {
                val o = messages.optJSONObject(i) ?: continue
                val from = o.optString("from")
                val id = o.optString("id")
                val ts = o.optLong("created_at")
                if (ts > newest) newest = ts
                val text = runCatching {
                    TheFeedCrypto.decrypt(TheFeedStore.chatSeed(context), from, o.optString("ciphertext_b64"))
                }.getOrElse { "[پیام خوانده نشد — کلید مخاطب عوض شده؟]" }
                TheFeedStore.appendChat(context, from, false, text, ts, id)
                if (TheFeedStore.contacts(context).none { it.second == from }) {
                    TheFeedStore.setContacts(context,
                        TheFeedStore.contacts(context) + (from.take(12) to from))
                }
                ackIds.add(id)
            }
            TheFeedStore.setChatSince(context, newest)
            runCatching { api.chatAck(address, ackIds) }
        }) { error ->
            status = if (error != null) "صندوق چت خوانده نشد: $error" else "صندوق چت به‌روز شد."
        }
    }

    // ============================================================ telegram
    private fun loadTelegramStatus() {
        io.execute {
            val info = runCatching { api.telegramStatus() }.getOrNull()
            if (info != null) main.post { telegramInfo = info; if (section == "telegram") rebuild() }
        }
    }

    private fun buildTelegram() {
        val cfg = TheFeedStore.activeConfig(context)
        val info = telegramInfo
        val mtprotoOn = info?.optBoolean("mtproto_over_dns") ?: (cfg?.mtprotoDomains?.isNotEmpty() == true)
        val (_, inner) = card("تلگرام", Icon.TELEGRAM,
            if (mtprotoOn) "تلگرام روی DNS روی این سرور فعال اعلام شده است."
            else "فید و میرور همین حالا کار می‌کنند؛ ورود با حساب تلگرام روی DNS هنوز روی سرور فعال نیست.")
        if (info != null && !mtprotoOn) {
            inner.addView(Kit.noteCard(context,
                "دلیل سرور: ${info.optString("reason")} تا وقتی ساب‌دامین اختصاصی و اشتراک پورت ۵۳ بدون شکستن موتور TirexNet DNS آماده نشود، این بخش را جعلی نشان نمی‌دهیم."),
                lp(MATCH, WRAP, 10))
        }
        if (cfg != null) {
            inner.addView(context.tv(
                "کانفیگ فعال: ${cfg.displayName}\nدامنه فید: ${cfg.domain}" +
                    (if (cfg.chatDomains.isNotEmpty()) "\nدامنه چت: ${cfg.chatDomains.joinToString(", ")}" else "") +
                    (if (cfg.mtprotoDomains.isNotEmpty()) "\nدامنه تلگرام: ${cfg.mtprotoDomains.joinToString(", ")}" else ""),
                12.5f, Palette.muted, 0).apply { setLineSpacing(0f, 1.3f) }, lp(MATCH, WRAP, 12))
        } else {
            inner.addView(context.tv("کانفیگ TheFeed وارد نشده؛ از تنظیمات ایمپورت کن تا دامنه‌های فید/چت/تلگرام مشخص شوند.",
                12.5f, Palette.muted, 0), lp(MATCH, WRAP, 12))
        }
        inner.addView(Kit.primaryButton(context, "باز کردن تلگرام") {
            val tg = Intent(Intent.ACTION_VIEW, Uri.parse("tg://resolve?domain=networkti"))
            try { context.startActivity(tg) } catch (_: Throwable) { openExternal("https://t.me/networkti") }
        }, lp(MATCH, WRAP, 14))
        inner.addView(Kit.ghostButton(context,
            if (showWebTelegram) "بستن تلگرام وب داخل برنامه" else "تلگرام وب داخل TirexNet") {
            showWebTelegram = !showWebTelegram; rebuild()
        }, lp(MATCH, WRAP, 10))
        if (showWebTelegram) {
            val web = WebView(context).apply {
                webViewClient = WebViewClient()
                settings.javaScriptEnabled = true
                settings.domStorageEnabled = true
                loadUrl("https://web.telegram.org/k/")
            }
            inner.addView(web, lp(MATCH, context.dpi(520), 12))
            inner.addView(Kit.noteCard(context,
                "این تلگرام وب رسمی است و داخل همین صفحه باز می‌شود؛ ورود با شماره خودت انجام می‌شود و TirexNet رمزت را نمی‌بیند."),
                lp(MATCH, WRAP, 10))
        }
        val joinInput = input("نام کاربری یا لینک دعوت گروه/کانال…")
        inner.addView(joinInput, lp(MATCH, context.dpi(52), 14))
        inner.addView(Kit.ghostButton(context, "رفتن به گفتگو / عضویت") {
            val raw = joinInput.text.toString().trim().removePrefix("@")
            val url = when {
                raw.startsWith("http") -> raw
                raw.startsWith("+") -> "https://t.me/$raw"
                raw.matches(Regex("[A-Za-z0-9_]{3,64}")) -> "https://t.me/$raw"
                else -> ""
            }
            if (url.isBlank()) onToast("نام کاربری یا لینک معتبر نیست.") else openExternal(url)
        }, lp(MATCH, WRAP, 10))
    }

    private fun openExternal(url: String) {
        runCatching {
            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        }.onFailure { onToast("باز نشد: $url") }
    }

    // ============================================================ resolvers
    private fun buildResolvers() {
        val (_, inner) = card("بانک ریزالور", Icon.GLOBE,
            "ریزالورهای DNS مشترک همه کانفیگ‌ها؛ سالم‌ها بر اساس تأخیر مرتب می‌شوند.")
        val bank = TheFeedStore.resolvers(context)
        val resultByAddr = resolverResults.associateBy { it.first }
        for (addr in bank) {
            val r = resultByAddr[addr]
            val row = LinearLayout(context).apply {
                orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
                setPadding(context.dpi(12), context.dpi(9), context.dpi(12), context.dpi(9))
                background = Palette.glass(context, 16f)
            }
            row.addView(context.tv(addr, 13.5f, Palette.text, 4), LinearLayout.LayoutParams(0, WRAP, 1f))
            if (r != null) {
                row.addView(Kit.pill(context,
                    if (r.second) "${r.third ?: 0} ms" else "بی‌پاسخ",
                    if (r.second) Palette.mint else Palette.red), lp(WRAP, WRAP, right = 8))
            }
            row.addView(Kit.iconButton(context, Icon.TRASH, "Remove $addr") {
                TheFeedStore.setResolvers(context, bank - addr); rebuild()
            }, lp(context.dpi(40), context.dpi(40)))
            inner.addView(row, lp(MATCH, WRAP, 10))
        }
        val addInput = input("ریزالور تازه، مثل 8.8.8.8 یا 8.8.8.8:53")
        inner.addView(addInput, lp(MATCH, context.dpi(52), 14))
        inner.addView(Kit.ghostButton(context, "افزودن ریزالور") {
            val addr = addInput.text.toString().trim()
            if (!addr.matches(Regex("[0-9.]+(:\\d+)?"))) {
                onToast("ریزالور باید IPv4 یا IPv4:port باشد."); return@ghostButton
            }
            TheFeedStore.setResolvers(context, bank + addr); rebuild()
        }, lp(MATCH, WRAP, 10))
        inner.addView(Kit.primaryButton(context, "تست همه از همین گوشی") {
            runIo({
                resolverResults = bank.map { ResolverProbe.probe(it) }
                    .sortedWith(compareBy({ !it.second }, { it.third ?: Long.MAX_VALUE }))
                val ok = resolverResults.filter { it.second }.map { it.first }
                if (ok.isNotEmpty()) {
                    TheFeedStore.setResolvers(context, ok + bank.filter { it !in ok })
                }
            }) { error ->
                status = if (error != null) "تست ریزالور ناموفق: $error"
                    else "تست تمام شد؛ ریزالورهای سالم اول فهرست آمدند."
            }
        }, lp(MATCH, WRAP, 10))
        inner.addView(Kit.ghostButton(context, "تست از سمت سرور") {
            runIo({ resolverResults = api.checkResolvers(bank) }) { error ->
                status = if (error != null) "تست سروری ناموفق: $error" else "نتیجه تست سرور آمد."
            }
        }, lp(MATCH, WRAP, 10))
        inner.addView(Kit.ghostButton(context, "گرفتن بانک سرور و ادغام") {
            runIo({
                val remote = api.serverResolvers()
                TheFeedStore.setResolvers(context, (bank + remote).distinct())
            }) { error ->
                status = if (error != null) "بانک سرور گرفته نشد: $error" else "بانک سرور ادغام شد."
            }
        }, lp(MATCH, WRAP, 10))

        val (_, scan) = card("اسکنر ریزالور", Icon.SEARCH,
            "یک شبکه /24 را از همین گوشی بررسی می‌کند و ریزالورهای پاسخ‌گو را به بانک اضافه می‌کند.")
        val scanInput = input("پایه شبکه، مثل 5.1.0.0/24 یا 8.8.8.0")
        scan.addView(scanInput, lp(MATCH, context.dpi(52), 10))
        scan.addView(Kit.primaryButton(context, "اسکن شبکه") {
            val base = scanInput.text.toString().trim().substringBefore('/')
            val parts = base.split(".")
            if (parts.size != 4 || parts.any { it.toIntOrNull() !in 0..255 }) {
                onToast("پایه شبکه معتبر نیست."); return@primaryButton
            }
            val prefix = parts.take(3).joinToString(".")
            runIo({
                val pool = Executors.newFixedThreadPool(32)
                val futures = (1..254).map { host ->
                    pool.submit<Triple<String, Boolean, Long?>> {
                        ResolverProbe.probe("$prefix.$host", timeoutMs = 700)
                    }
                }
                val found = futures.mapNotNull { runCatching { it.get() }.getOrNull() }
                    .filter { it.second }
                    .sortedBy { it.third ?: Long.MAX_VALUE }
                pool.shutdown()
                resolverResults = found
                if (found.isNotEmpty()) {
                    TheFeedStore.setResolvers(context,
                        (found.map { it.first } + TheFeedStore.resolvers(context)).distinct())
                }
            }) { error ->
                status = if (error != null) "اسکن ناموفق: $error"
                    else "اسکن تمام شد؛ ${resolverResults.size} ریزالور پاسخ‌گو پیدا و به بانک اضافه شد."
            }
        }, lp(MATCH, WRAP, 10))
    }

    // ============================================================ settings
    private fun buildSettings() {
        val cfg = TheFeedStore.activeConfig(context)
        val (_, serverBox) = card("سرور TirexNet Feed", Icon.SERVERS,
            "پیش‌فرض سرور خودت است؛ اگر سرور دیگری داری آدرس پایه API را عوض کن.")
        val baseInput = input("آدرس پایه API", TheFeedStore.apiBase(context))
        serverBox.addView(baseInput, lp(MATCH, context.dpi(52), 10))
        serverBox.addView(Kit.primaryButton(context, "ذخیره و تست سرور") {
            TheFeedStore.setApiBase(context, baseInput.text.toString())
            runIo({ metaInfo = api.meta() }) { error ->
                status = if (error != null) "سرور پاسخ نداد: $error"
                    else "سرور وصل است: ${metaInfo?.optString("name")} نسخه ${metaInfo?.optString("version")} • دامنه ${metaInfo?.optString("domain")}"
            }
        }, lp(MATCH, WRAP, 10))
        serverBox.addView(Kit.ghostButton(context, "برگرداندن به سرور پیش‌فرض") {
            TheFeedStore.setApiBase(context, TheFeedStore.DEFAULT_API_BASE)
            status = "آدرس پایه به سرور پیش‌فرض برگشت."
            rebuild()
        }, lp(MATCH, WRAP, 10))
        metaInfo?.let { meta ->
            val caps = meta.optJSONObject("capabilities")
            val limits = meta.optJSONObject("limits")
            serverBox.addView(context.tv(
                "قابلیت‌ها: فید ${caps?.optBoolean("feed")} • میرور ${caps?.optBoolean("mirror")} • " +
                    "چت ${caps?.optBoolean("chat")} • تلگرام روی DNS ${caps?.optBoolean("telegram_mtproto_over_dns")}\n" +
                    "سقف‌ها: ${limits?.optInt("msg_limit")} پست هر کانال • چت ${limits?.optInt("chat_send_per_hour")} پیام/ساعت",
                12f, Palette.muted, 0).apply { setLineSpacing(0f, 1.3f) }, lp(MATCH, WRAP, 12))
        }

        val (_, cfgBox) = card("کانفیگ‌ها", Icon.FILE,
            "کانفیگ thefeed:// یا tirexnet://feed/ را ایمپورت کن؛ داخل پروفایل‌های TirexNet هم ذخیره و کامل دیکد می‌شود.")
        if (cfg != null) {
            cfgBox.addView(context.tv(
                "فعال: ${cfg.displayName}\nدامنه: ${cfg.domain}\n" +
                    "کلید سرور (sk): ${cfg.serverKeyState}\n" +
                    "دامنه‌های اضافه: ${cfg.extraDomains.joinToString(", ").ifBlank { "—" }}\n" +
                    "ریزالورها: ${cfg.resolvers.joinToString(", ").ifBlank { "—" }}",
                12.5f, Palette.muted, 0).apply { setLineSpacing(0f, 1.3f) }, lp(MATCH, WRAP, 10))
            cfgBox.addView(Kit.ghostButton(context, "کپی کانفیگ فعال") {
                copy("thefeed config", TheFeedStore.activeConfigRaw(context))
            }, lp(MATCH, WRAP, 10))
        }
        val importInput = input("thefeed://…", multiline = true)
        cfgBox.addView(importInput, lp(MATCH, WRAP, 12))
        cfgBox.addView(Kit.primaryButton(context, "ایمپورت کانفیگ") {
            val raw = importInput.text.toString().trim()
            val parsed = TheFeedConfig.parse(raw)
            if (parsed == null) {
                onToast("کانفیگ معتبر نیست؛ باید thefeed://دامنه/کلید?… باشد.")
                return@primaryButton
            }
            TheFeedStore.setActiveConfig(context, raw)
            onImportConfig(raw)
            status = "کانفیگ ${parsed.displayName} فعال شد و به پروفایل‌ها هم اضافه شد."
            loadFeedChannels()
        }, lp(MATCH, WRAP, 10))
        val manualDomain = input("یا دامنه فید را دستی وارد کن")
        val manualKey = input("کلید / رمز کانفیگ")
        cfgBox.addView(manualDomain, lp(MATCH, context.dpi(52), 12))
        cfgBox.addView(manualKey, lp(MATCH, context.dpi(52), 10))
        cfgBox.addView(Kit.ghostButton(context, "ساخت و فعال‌سازی دستی") {
            val domain = manualDomain.text.toString().trim().lowercase()
            val key = manualKey.text.toString().trim()
            if (!domain.contains('.') || key.isBlank()) {
                onToast("دامنه و کلید لازم است."); return@ghostButton
            }
            val raw = TheFeedConfig("thefeed", domain, key, domain,
                resolvers = TheFeedStore.resolvers(context).take(2)).build()
            TheFeedStore.setActiveConfig(context, raw)
            onImportConfig(raw)
            status = "کانفیگ دستی فعال شد."
            rebuild()
        }, lp(MATCH, WRAP, 10))

        val (_, about) = card("درباره", Icon.INFO)
        about.addView(context.tv(
            "بخش Telegram داخل TirexNet تجربه‌ای هم‌خانواده با TheFeed است: فید کانال‌ها، میرور، " +
                "چت رمزنگاری‌شده، تلگرام، بانک ریزالور و تنظیمات.\n\n" +
                "TheFeed: github.com/sartoopjj/thefeed — MIT License, Copyright (c) 2026 Sarto. " +
                "پیاده‌سازی این بخش اصلی و مخصوص TirexNet است و کد بالادستی کپی نشده؛ " +
                "فرمت کانفیگ thefeed:// برای سازگاری ایمپورت پیاده شده است.\n\n" +
                "محدودیت صادقانه: تلگرام روی DNS (ورود با حساب خودت از مسیر DNS) وقتی فعال می‌شود که " +
                "سرور ساب‌دامین اختصاصی MTProto اعلام کند؛ تا آن موقع فید، میرور و چت از سرور TirexNet Feed " +
                "و تلگرام وب رسمی داخل برنامه کار می‌کنند.",
            12.5f, Palette.muted, 0).apply { setLineSpacing(0f, 1.35f) }, lp(MATCH, WRAP, 10))
        about.addView(Kit.ghostButton(context, "صفحه TheFeed در گیت‌هاب") {
            openExternal("https://github.com/sartoopjj/thefeed")
        }, lp(MATCH, WRAP, 12))
    }
}
