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
import android.widget.BaseAdapter
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ListView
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
import java.io.File
import java.net.URL
import java.util.UUID
import java.util.concurrent.Executors

/**
 * Telegram section: Feed / Mirror / Chat / Telegram / Resolvers / Settings.
 *
 * Feed is the real TheFeed client: metadata, channels and messages are
 * fetched over DNS TXT through each config's own resolvers (r=) and
 * domains (domain + d=), verified against sk= when pinned, cached on
 * disk per profile and only refetched when the metadata hash/lastMsgId
 * changed. The channel list merges every profile — the user's active
 * config first (never replaced), then the built-in upstream default
 * profiles with their shared resolver preset — de-duplicated by channel
 * name, each channel labelled with and opened through its origin
 * profile. One profile failing never drops the others. There is no
 * silent HTTP or t.me fallback for a config feed.
 * Mirror is the separately labelled public HTTPS preview (t.me/s).
 * Chat keeps the existing end-to-end encrypted mailbox; Telegram web is
 * the official web client, labelled as such.
 *
 * Experience inspired by TheFeed (MIT, Copyright (c) 2026 Sarto).
 */
class TheFeedScreen(
    ctx: Context,
    private val onImportConfig: (String) -> Unit,
    private val onToast: (String) -> Unit
) : LinearLayout(ctx) {

    private val MATCH = ViewGroup.LayoutParams.MATCH_PARENT
    private val WRAP = ViewGroup.LayoutParams.WRAP_CONTENT
    private val api = TheFeedApi(ctx)
    private val cache = TheFeedCache(ctx)
    // Bounded: a cached pool spawned one thread per channel row/avatar and
    // OOM-crashed weak phones (Galaxy M10) while the feed loaded.
    private val io = Executors.newFixedThreadPool(3)
    private val main = Handler(Looper.getMainLooper())
    // Bounded bitmap caches (weak phones): oldest entries evicted first.
    private val imageCache = LinkedHashMap<String, Bitmap>()
    private val mediaBitmaps = LinkedHashMap<String, Bitmap>()
    private val mediaBusy = HashSet<String>()
    // In-flight dedupe so rebuilds never re-queue the same avatar/image.
    private val avatarInFlight = HashSet<String>()
    private val imageInFlight = HashSet<String>()
    /** Channel rows built at once; the rest load from a button (no removal). */
    private var feedChannelsShown = 30
    private val logLines = ArrayDeque<String>()

    private var section = "feed"
    private var status = ""
    private var busy = false

    // Feed (DNS) state — one client + cache entry per profile.
    private val dnsClients = HashMap<String, TheFeedDnsClient>()
    private var profileFeeds: List<TfProfileFeed> = emptyList()
    /** Active config's metadata (chat/telegram sections read this). */
    private var metadata: TfMetadata? = null
    private var feedError = ""
    private val relayRepoByDomain = HashMap<String, String>()
    private val profilePicsByDomain = HashMap<String, TfProfilePics>()
    private var serverVersion = ""
    private var openInfo: TfChannelInfo? = null
    /** Origin config of the open channel; its messages/media/send use it. */
    private var openConfig: TheFeedConfig? = null
    private var openMessages: List<TfDisplayMessage> = emptyList()
    private var openFromCache = false
    /**
     * Loaded window of the open channel: newest 20 first, +20 older per
     * button tap. Only loaded messages are rendered, cached on disk or
     * have media fetched; pending older ones are neither.
     */
    private var openWindow = TheFeedMessages.Window(emptyList(), emptyList(), 0)
    private var searchQuery = ""
    private var mediaOnly = false
    private val expandedIds = HashSet<Long>()
    private var messageAdapter: MessageAdapter? = null

    // Mirror (HTTPS) state
    private var mirrorOpen: FeedChannel? = null
    private var mirrorHasOlder = false
    private val mirrorExpanded = HashSet<Long>()

    // Chat / telegram state
    private var chatContact: Pair<String, String>? = null
    private var telegramInfo: JSONObject? = null
    private var showWebTelegram = false
    private var resolverResults: List<TfResolverInfo> = emptyList()

    private val topBox = LinearLayout(ctx).apply { orientation = VERTICAL }
    private val contentBox = FrameLayout(ctx)

    init {
        orientation = VERTICAL
        topBox.setPadding(ctx.dpi(20), ctx.dpi(4), ctx.dpi(20), 0)
        addView(topBox, LinearLayout.LayoutParams(MATCH, WRAP))
        addView(contentBox, LinearLayout.LayoutParams(MATCH, 0, 1f))
        loadCachedMetadata()
        rebuild()
        refreshFeed()
    }

    private fun lp(w: Int, h: Int, top: Int = 0, bottom: Int = 0, left: Int = 0, right: Int = 0) =
        LinearLayout.LayoutParams(w, h).apply {
            topMargin = context.dpi(top); bottomMargin = context.dpi(bottom)
            leftMargin = context.dpi(left); rightMargin = context.dpi(right)
        }

    private fun log(line: String) {
        synchronized(logLines) {
            logLines.addLast(line)
            while (logLines.size > 40) logLines.removeFirst()
        }
    }

    /** Never show raw Java/Android exception text to the user. */
    private fun friendlyError(e: Throwable): String {
        val raw = (e.message ?: "").lowercase()
        return when {
            e is NoSuchFieldError || e is NoSuchMethodError || e is NoClassDefFoundError ->
                "این نسخه با گوشی شما سازگار نبود؛ برنامه را به آخرین نسخه به‌روز کنید."
            "no active config" in raw -> "کانفیگ TheFeed فعال نیست؛ از تنظیمات ایمپورت کنید."
            "no active resolvers" in raw || "no resolver" in raw ->
                "ریزالور سالمی در دسترس نیست؛ ریزالورهای کانفیگ را در بخش ریزالور تست کنید."
            "timed out" in raw || "timeout" in raw ->
                "پاسخ ریزالورها دیر رسید؛ اینترنت را بررسی و دوباره تازه‌سازی کنید."
            "did not decrypt" in raw || "signature" in raw || "hash mismatch" in raw ->
                "پاسخ سرور معتبر نبود؛ کانفیگ و کلید آن را بررسی کنید."
            "no txt record" in raw || "dns error" in raw ->
                "ریزالورها پاسخ معتبر ندادند؛ ریزالورهای کانفیگ را در بخش ریزالور تست کنید."
            e.message?.any { it in '\u0600'..'\u06FF' } == true -> e.message!!
            else -> "اتصال به فید ناموفق بود؛ ریزالورهای کانفیگ را تست و دوباره تلاش کنید."
        }
    }

    private fun runIo(work: () -> Unit, done: (String?) -> Unit) {
        busy = true
        rebuild()
        io.execute {
            var error: String? = null
            try { work() } catch (e: Throwable) {
                log("error: ${e.javaClass.simpleName}: ${e.message}")
                error = friendlyError(e)
            }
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

    /** Every profile in the merged feed: active config first, then defaults. */
    private fun feedProfiles(): List<Pair<TheFeedConfig, Boolean>> =
        TheFeedMerge.profiles(
            TheFeedStore.activeConfig(context), TheFeedDefaultProfiles.configs()
        )

    /**
     * DNS client bound to one config (its own r= resolvers, else the shared
     * bank); rebuilt when config/settings/resolvers change. One per profile,
     * so a channel is always read through its origin config.
     */
    private fun clientFor(cfg: TheFeedConfig): TheFeedDnsClient {
        val settings = TheFeedStore.clientSettings(context)
        val (resolvers, _) = TheFeedStore.effectiveResolvers(context, cfg)
        val key = listOf(
            cfg.domain, cfg.key.hashCode().toString(), cfg.extraDomains.joinToString(","),
            cfg.serverKey, resolvers.joinToString(","), settings.toString()
        ).joinToString("|")
        synchronized(dnsClients) {
            dnsClients[key]?.let { return it }
            val created = TheFeedDnsClient(
                cfg, resolvers, settings,
                onStats = { stats -> TheFeedStore.setResolverStats(context, stats) },
                log = { line -> log(line) }
            ).also { it.importStats(TheFeedStore.resolverStats(context)) }
            dnsClients[key] = created
            return created
        }
    }

    /** Active config's client (resolvers/settings/admin/scanner sections). */
    private fun client(): TheFeedDnsClient? =
        TheFeedStore.activeConfig(context)?.let { clientFor(it) }

    private fun closeClients() {
        synchronized(dnsClients) {
            dnsClients.values.forEach { runCatching { it.close() } }
            dnsClients.clear()
        }
    }

    // ============================================================ chrome
    private fun rebuild() {
        topBox.removeAllViews()
        topBox.addView(header())
        topBox.addView(subNav(), lp(MATCH, WRAP, 12))
        if (status.isNotBlank()) {
            topBox.addView(Kit.noteCard(context, status), lp(MATCH, WRAP, 12))
        }
        if (busy) {
            topBox.addView(
                Kit.stateView(
                    context, Kit.StateKind.LOADING, "در حال دریافت…",
                    if (section == "feed") "از طریق DNS و ریزالورهای خود کانفیگ خوانده می‌شود."
                    else "داده واقعی دریافت می‌شود."
                ), lp(MATCH, WRAP, 12)
            )
        }
        contentBox.removeAllViews()
        if (section == "feed" && openInfo != null) {
            contentBox.addView(buildMessages(), FrameLayout.LayoutParams(MATCH, MATCH))
            return
        }
        val body = LinearLayout(context).apply { orientation = VERTICAL }
        val col = LinearLayout(context).apply {
            orientation = VERTICAL
            setPadding(context.dpi(20), 0, context.dpi(20), context.dpi(28))
        }
        col.addView(body, LinearLayout.LayoutParams(MATCH, WRAP))
        val scroll = ScrollView(context).apply {
            isVerticalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
            clipToPadding = false
            isFillViewport = true
            addView(col, FrameLayout.LayoutParams(MATCH, WRAP))
        }
        contentBox.addView(scroll, FrameLayout.LayoutParams(MATCH, MATCH))
        when (section) {
            "feed" -> buildFeed(body)
            "mirror" -> buildMirror(body)
            "chat" -> buildChat(body)
            "telegram" -> buildTelegram(body)
            "resolvers" -> buildResolvers(body)
            else -> buildSettings(body)
        }
    }

    private fun header(): View {
        val row = LinearLayout(context).apply {
            orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
        }
        row.addView(Kit.badge(context, Icon.TELEGRAM, Palette.accent, 44),
            lp(context.dpi(44), context.dpi(44), right = 12))
        val titles = LinearLayout(context).apply { orientation = VERTICAL }
        titles.addView(context.tv("Telegram", 20f, Palette.text, 2))
        val cfg = TheFeedStore.activeConfig(context)
        val mergedCount = TheFeedMerge.merge(profileFeeds).size
        val subtitle = when {
            mergedCount > 0 ->
                "TheFeed • $mergedCount کانال از ${profileFeeds.count { it.metadata != null }} پروفایل (DNS)"
            cfg != null -> "TheFeed • ${cfg.displayName} • ${cfg.domain}"
            else -> "TheFeed • پروفایل‌های پیش‌فرض"
        }
        titles.addView(context.tv(subtitle, 11.5f, Palette.muted, 0), lp(MATCH, WRAP, 3))
        row.addView(titles, LinearLayout.LayoutParams(0, WRAP, 1f))
        row.addView(Kit.iconButton(context, Icon.REFRESH, "Refresh") {
            status = ""
            when (section) {
                "feed" -> if (openInfo != null) refreshOpenChannel() else refreshFeed()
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
                if (key != "feed") { openInfo = null; openConfig = null }
                if (key != "mirror") mirrorOpen = null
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
        et.inputType = if (multiline)
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
        else InputType.TYPE_CLASS_TEXT
        return et
    }

    private fun card(
        body: LinearLayout, title: String, icon: Icon, subtitle: String? = null
    ): LinearLayout {
        val (cardView, inner) = Kit.card(context, title, icon, Palette.accent, subtitle)
        body.addView(cardView, lp(MATCH, WRAP, 14))
        return inner
    }

    /** Decode at most ~720px on the long side: full-size bitmaps OOM weak phones. */
    private fun decodeDownsampled(bytes: ByteArray): Bitmap? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
        var sample = 1
        while (maxOf(bounds.outWidth, bounds.outHeight) / (sample * 2) >= 640) sample *= 2
        return BitmapFactory.decodeByteArray(
            bytes, 0, bytes.size, BitmapFactory.Options().apply { inSampleSize = sample }
        )
    }

    private fun trimBitmaps(map: LinkedHashMap<String, Bitmap>) {
        while (map.size > 16) map.remove(map.keys.first())
    }

    private fun loadImage(url: String, target: ImageView) {
        if (url.isBlank()) { target.visibility = View.GONE; return }
        imageCache[url]?.let { target.setImageBitmap(it); return }
        synchronized(imageInFlight) { if (!imageInFlight.add(url)) return }
        io.execute {
            val bmp = runCatching {
                val conn = URL(url).openConnection() as java.net.HttpURLConnection
                conn.connectTimeout = 12000; conn.readTimeout = 20000
                try {
                    if (conn.contentLengthLong > 6L * 1024 * 1024) null
                    else conn.inputStream.use { input ->
                        val buf = java.io.ByteArrayOutputStream()
                        val chunk = ByteArray(16384)
                        while (true) {
                            val n = input.read(chunk); if (n < 0) break
                            buf.write(chunk, 0, n)
                            if (buf.size() > 6 * 1024 * 1024) break
                        }
                        if (buf.size() > 6 * 1024 * 1024) null
                        else decodeDownsampled(buf.toByteArray())
                    }
                } finally { conn.disconnect() }
            }.getOrNull()
            synchronized(imageInFlight) { imageInFlight.remove(url) }
            if (bmp != null) main.post {
                imageCache[url] = bmp; trimBitmaps(imageCache)
                target.setImageBitmap(bmp)
            }
        }
    }

    private fun openExternal(url: String) {
        runCatching {
            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        }.onFailure { onToast("باز نشد: $url") }
    }

    // ============================================================ feed (DNS)
    /** Per-profile cache first, so the merged list shows before DNS answers. */
    private fun loadCachedMetadata() {
        profileFeeds = feedProfiles().map { (cfg, isActive) ->
            val cached = cache.getMetadata(cfg.domain)
            relayRepoByDomain[cfg.domain] = TheFeedStore.relayRepo(context, cfg.domain)
            TfProfileFeed(
                config = cfg, isActive = isActive,
                metadata = cached?.first, fromCacheAt = cached?.second ?: 0L
            )
        }
        metadata = profileFeeds.firstOrNull { it.isActive }?.metadata
    }

    /**
     * Refresh every profile in parallel, each through its own resolvers.
     * A failing profile keeps its cache + its own error; the rest still land.
     */
    private fun refreshFeed() {
        val profiles = feedProfiles()
        runIo({
            val pool = Executors.newFixedThreadPool(minOf(3, profiles.size).coerceAtLeast(1))
            try {
                val futures = profiles.map { (cfg, isActive) ->
                    pool.submit<TfProfileFeed> { fetchProfileFeed(cfg, isActive) }
                }
                profileFeeds = futures.map { it.get() }
            } finally {
                pool.shutdown()
            }
            metadata = profileFeeds.firstOrNull { it.isActive }?.metadata
            feedError = profileFeeds.firstOrNull { it.error.isNotBlank() }?.error ?: ""
        }) {
            val merged = TheFeedMerge.merge(profileFeeds)
            val total = TheFeedMerge.totalChannels(profileFeeds)
            val ok = profileFeeds.count { it.metadata != null && it.error.isBlank() }
            val failed = profileFeeds.filter { it.error.isNotBlank() }
            status = buildString {
                append("فید از DNS خوانده شد: ${merged.size} کانال یکتا")
                if (total != merged.size) append(" (از $total کانال همه پروفایل‌ها)")
                append(" • $ok از ${profileFeeds.size} پروفایل سالم")
                for (feed in profileFeeds) {
                    append("\n${feed.config.displayName}: ")
                    append(
                        when {
                            feed.error.isNotBlank() && feed.metadata != null ->
                                "${feed.channelCount} کانال از کش (خطا: ${feed.error})"
                            feed.error.isNotBlank() -> "خوانده نشد (${feed.error})"
                            else -> "${feed.channelCount} کانال"
                        }
                    )
                }
                if (failed.isNotEmpty() && merged.isEmpty()) {
                    append("\nریزالورها را در بخش ریزالور تست کن.")
                }
            }
        }
    }

    /** One profile's metadata + titles + pics, isolated from the others. */
    private fun fetchProfileFeed(cfg: TheFeedConfig, isActive: Boolean): TfProfileFeed {
        val cached = cache.getMetadata(cfg.domain)
        return try {
            val dns = clientFor(cfg)
            val meta = dns.fetchMetadata()
            val titles = dns.fetchTitles()
            val withTitles = meta.copy(channels = meta.channels.map { ch ->
                ch.copy(displayName = titles[ch.name] ?: ch.displayName)
            })
            cache.putMetadata(cfg.domain, withTitles, titles)
            val repo = dns.fetchRelayRepo()
            if (repo.isNotBlank()) {
                relayRepoByDomain[cfg.domain] = repo
                TheFeedStore.setRelayRepo(context, cfg.domain, repo)
            }
            dns.fetchProfilePics()?.let { profilePicsByDomain[cfg.domain] = it }
            if (isActive) serverVersion = dns.fetchVersion()
            log("metadata ok: ${cfg.domain} ${withTitles.channels.size} channels")
            TfProfileFeed(cfg, isActive, metadata = withTitles)
        } catch (e: Throwable) {
            log("metadata failed: ${cfg.domain}: ${e.javaClass.simpleName}: ${e.message}")
            TfProfileFeed(
                cfg, isActive,
                metadata = cached?.first,
                error = friendlyError(e),
                fromCacheAt = cached?.second ?: 0L
            )
        }
    }

    private fun buildFeed(body: LinearLayout) {
        val merged = TheFeedMerge.merge(profileFeeds)
        val total = TheFeedMerge.totalChannels(profileFeeds)
        val inner = card(
            body, "کانال‌های فید", Icon.FEED,
            "DNS TXT • ${merged.size} کانال یکتا از ${profileFeeds.size} پروفایل" +
                (if (total != merged.size) " ($total با تکراری‌ها)" else "")
        )
        // Per-profile status: channel count, cache age or its own error.
        for (feed in profileFeeds) {
            val line = buildString {
                append(feed.config.displayName)
                if (feed.isActive) append(" (کانفیگ فعال شما)")
                append(" • ${feed.config.domain} • ")
                append(
                    when {
                        feed.metadata == null && feed.error.isBlank() -> "در حال خواندن از DNS…"
                        feed.metadata == null -> "خوانده نشد: ${feed.error}"
                        feed.error.isNotBlank() ->
                            "${feed.channelCount} کانال از کش • خطای تازه‌سازی: ${feed.error}"
                        else -> "${feed.channelCount} کانال"
                    }
                )
                if (feed.fromCacheAt > 0 && feed.metadata != null) {
                    append(" • کش ${TheFeedMessages.formatTimestamp(feed.fromCacheAt)}")
                }
            }
            inner.addView(context.tv(line, 11.5f, Palette.dim, 0), lp(MATCH, WRAP, 6))
        }
        val activeMeta = metadata
        if (activeMeta != null) {
            val flags = ArrayList<String>()
            if (activeMeta.telegramLoggedIn) flags.add("سرور کانفیگ فعال به تلگرام وصل است")
            if (activeMeta.chatAvailable) flags.add("چت روی سرور فعال است")
            if (activeMeta.mtprotoAvailable) flags.add("تلگرام روی DNS فعال است")
            if (serverVersion.isNotBlank()) flags.add("نسخه سرور $serverVersion")
            if (flags.isNotEmpty()) {
                inner.addView(context.tv(flags.joinToString(" • "), 11.5f, Palette.dim, 0),
                    lp(MATCH, WRAP, 8))
            }
        }
        if (merged.isEmpty()) {
            inner.addView(Kit.stateView(
                context, Kit.StateKind.EMPTY, "هنوز کانالی نیامده",
                if (feedError.isNotBlank()) feedError
                else "دکمه تازه‌سازی را بزن تا کانال‌های همه پروفایل‌ها از DNS خوانده شوند."
            ), lp(MATCH, WRAP, 10))
        }
        // Build only the first rows (views + avatars); more load on tap so
        // a long channel list cannot crash weak phones. Nothing is removed.
        for (item in merged.take(feedChannelsShown)) {
            inner.addView(feedChannelRow(item), lp(MATCH, WRAP, 10))
        }
        if (merged.size > feedChannelsShown) {
            inner.addView(Kit.ghostButton(
                context,
                "کانال‌های بیشتر (${merged.size - feedChannelsShown} مانده)"
            ) { feedChannelsShown += 30; rebuild() }, lp(MATCH, WRAP, 10))
        }
        inner.addView(Kit.primaryButton(context, "تازه‌سازی همه پروفایل‌ها از DNS") { refreshFeed() },
            lp(MATCH, WRAP, 14))
        if (TheFeedStore.activeConfig(context) != null) {
            inner.addView(Kit.ghostButton(context, "تست ریزالورهای کانفیگ فعال") {
                section = "resolvers"; rebuild(); probeResolvers()
            }, lp(MATCH, WRAP, 10))
        }
        buildSavedNotes(body)
        buildLog(body)
    }

    private fun feedChannelRow(item: TfMergedChannel): View {
        val cfg = item.config
        val ch = item.info
        val row = LinearLayout(context).apply {
            orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            setPadding(context.dpi(12), context.dpi(9), context.dpi(12), context.dpi(9))
            background = Palette.glass(context, 16f)
            isClickable = true; isFocusable = true
            contentDescription = ch.title
            setOnClickListener { openFeedChannel(item) }
            pressable(0.98f)
        }
        val avatar = FrameLayout(context).apply {
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL; setColor(Palette.olive)
                setStroke(context.dpi(2), Palette.stroke)
            }
            clipToOutline = true
        }
        val initial = context.tv(ch.title.take(1).uppercase(), 17f, Palette.text, 2).apply {
            gravity = Gravity.CENTER
        }
        avatar.addView(initial, FrameLayout.LayoutParams(MATCH, MATCH))
        val avatarImage = ImageView(context).apply {
            scaleType = ImageView.ScaleType.CENTER_CROP
        }
        avatar.addView(avatarImage, FrameLayout.LayoutParams(MATCH, MATCH))
        loadAvatar(cfg, ch, avatarImage)
        row.addView(avatar, lp(context.dpi(44), context.dpi(44), right = 12))
        val texts = LinearLayout(context).apply { orientation = VERTICAL }
        texts.addView(context.tv(ch.title, 14.5f, Palette.text, 2).apply { maxLines = 1 })
        val seen = TheFeedStore.lastSeenMsgId(context, cfg.domain, ch.name)
        val isNew = seen > 0 && ch.lastMsgId > seen
        texts.addView(context.tv(
            "@${ch.name} • ${TheFeedMessages.channelTypeLabel(ch.chatType)}" +
                (if (ch.canSend) " • قابل ارسال" else "") +
                (if (ch.lastMsgId > 0) " • آخرین پیام #${ch.lastMsgId}" else ""),
            11.5f, Palette.muted, 0
        ).apply { maxLines = 1 }, lp(MATCH, WRAP, 3))
        texts.addView(context.tv(
            "از پروفایل ${item.originLabel}" + (if (item.isActive) " (فعال شما)" else ""),
            11f, Palette.dim, 0
        ).apply { maxLines = 1 }, lp(MATCH, WRAP, 2))
        row.addView(texts, LinearLayout.LayoutParams(0, WRAP, 1f))
        if (isNew) {
            row.addView(Kit.pill(context, "جدید", Palette.mint), lp(WRAP, WRAP, right = 8))
        }
        row.addView(IconView(context, Icon.CHEVRON, Palette.dim),
            lp(context.dpi(18), context.dpi(18)))
        return row
    }

    private fun loadAvatar(cfg: TheFeedConfig, ch: TfChannelInfo, target: ImageView) {
        val entry = profilePicsByDomain[cfg.domain]?.entries
            ?.firstOrNull { it.username == ch.name } ?: return
        val key = "avatar:${cfg.domain}:${ch.name}"
        mediaBitmaps[key]?.let { target.setImageBitmap(it); return }
        if (entry.size > 300_000) return
        synchronized(avatarInFlight) { if (!avatarInFlight.add(key)) return }
        io.execute {
            val bytes = runCatching {
                val meta = TfMediaMeta(
                    "[IMAGE]", entry.size, listOf(entry.dnsChannel > 0, false),
                    entry.dnsChannel, entry.dnsBlocks, entry.crc32, ""
                )
                cache.getMedia(cfg.domain, meta) ?: clientFor(cfg).fetchMediaDns(meta).also {
                    cache.putMedia(cfg.domain, meta, it,
                        TheFeedStore.clientSettings(context).cacheCapMb)
                }
            }.getOrNull()
            synchronized(avatarInFlight) { avatarInFlight.remove(key) }
            if (bytes == null) return@execute
            val bmp = decodeDownsampled(bytes) ?: return@execute
            main.post {
                mediaBitmaps[key] = bmp; trimBitmaps(mediaBitmaps)
                target.setImageBitmap(bmp)
            }
        }
    }

    /** Open through the channel's origin config, never the active one. */
    private fun openFeedChannel(item: TfMergedChannel) {
        val cfg = item.config
        val info = item.info
        openInfo = info
        openConfig = cfg
        searchQuery = ""
        mediaOnly = false
        expandedIds.clear()
        openWindow = TheFeedMessages.Window(emptyList(), emptyList(), 0)
        openMessages = emptyList()
        val cached = cache.isCurrent(cfg.domain, info)
        if (cached != null) {
            // Only the newest 20 are loaded; an old whole-channel cache is
            // rewritten down to that window so disk holds loaded messages only.
            val window = TheFeedMessages.initialWindow(cached.messages)
            openWindow = TheFeedMessages.Window(
                window.loaded, window.pendingOlder,
                maxOf(cached.totalCount, window.total)
            )
            if (cached.messages.size > window.loaded.size) {
                cache.putLoadedChannel(cfg.domain, info, window.loaded, openWindow.total)
            }
            openMessages = TheFeedMessages.toDisplay(openWindow.loaded)
            openFromCache = true
            TheFeedStore.setLastSeenMsgId(context, cfg.domain, info.name, info.lastMsgId)
            status = "${openMessages.size} پیام آخر ${info.title} از کش خوانده شد (بدون کوئری DNS)."
            rebuild()
            return
        }
        runIo({
            val dns = clientFor(cfg)
            val fresh = dns.fetchChannelMessages(info)
            // The DNS blob arrives whole by protocol, but only the newest
            // 20 are loaded/cached; older ones wait for the button.
            openWindow = TheFeedMessages.initialWindow(fresh)
            cache.putLoadedChannel(cfg.domain, info, openWindow.loaded, openWindow.total)
            openMessages = TheFeedMessages.toDisplay(openWindow.loaded)
            openFromCache = false
            TheFeedStore.setLastSeenMsgId(context, cfg.domain, info.name, info.lastMsgId)
        }) { error ->
            status = if (error != null) {
                val fallback = cache.getChannel(cfg.domain, info)
                if (fallback != null) {
                    val window = TheFeedMessages.initialWindow(fallback.messages)
                    openWindow = TheFeedMessages.Window(
                        window.loaded, window.pendingOlder,
                        maxOf(fallback.totalCount, window.total)
                    )
                    openMessages = TheFeedMessages.toDisplay(openWindow.loaded)
                    openFromCache = true
                    "دریافت تازه ناموفق بود ($error)؛ نسخه کش‌شده نشان داده می‌شود."
                } else {
                    openInfo = null
                    openConfig = null
                    "پیام‌های کانال از DNS خوانده نشد: $error"
                }
            } else {
                "${openMessages.size} پیام آخر ${info.title} از DNS پروفایل ${cfg.displayName} لود و کش شد."
            }
        }
    }

    /** Button at the end of the list: load the next 20 older messages. */
    private fun loadOlderMessages() {
        val info = openInfo ?: return
        val cfg = openConfig ?: return
        if (openWindow.pendingOlder.isNotEmpty()) {
            openWindow = TheFeedMessages.loadOlder(openWindow)
            cache.putLoadedChannel(cfg.domain, info, openWindow.loaded, openWindow.total)
            openMessages = TheFeedMessages.toDisplay(openWindow.loaded)
            status = "${openMessages.size} پیام لود شد (از ${openWindow.total})."
            rebuild()
            return
        }
        if (!openWindow.hasOlder) return
        // Reopened from cache: older messages were never cached, fetch the
        // channel blob once and take the next 20 older than the window.
        val oldestLoadedId = openWindow.loaded.firstOrNull()?.id ?: Long.MAX_VALUE
        runIo({
            val fresh = clientFor(cfg).fetchChannelMessages(info)
            val older = fresh.filter { it.id < oldestLoadedId }.sortedBy { it.id }
            val chunk = older.takeLast(TheFeedMessages.PAGE_SIZE)
            openWindow = TheFeedMessages.Window(
                loaded = chunk + openWindow.loaded,
                pendingOlder = older.dropLast(chunk.size),
                total = maxOf(fresh.size, openWindow.total)
            )
            cache.putLoadedChannel(cfg.domain, info, openWindow.loaded, openWindow.total)
            openMessages = TheFeedMessages.toDisplay(openWindow.loaded)
            openFromCache = false
        }) { error ->
            status = if (error != null) "لود پیام‌های قبلی ناموفق بود: $error"
            else "${openMessages.size} پیام لود شد (از ${openWindow.total})."
        }
    }

    /** Refresh only the open channel's origin profile. */
    private fun refreshOpenChannel() {
        val info = openInfo ?: return
        val cfg = openConfig ?: return
        val isActive = TheFeedStore.activeConfig(context)?.domain == cfg.domain
        runIo({
            val feed = fetchProfileFeed(cfg, isActive)
            profileFeeds = profileFeeds.map {
                if (it.config.domain == cfg.domain && it.config.key == cfg.key) feed else it
            }
            if (isActive) metadata = feed.metadata
            if (feed.error.isNotBlank() && feed.metadata == null) {
                throw TfDnsException(feed.error)
            }
            val freshInfo = feed.metadata?.channels
                ?.firstOrNull { it.name == info.name } ?: info
            openInfo = freshInfo
            if (cache.isCurrent(cfg.domain, freshInfo) != null) {
                openFromCache = true
                return@runIo
            }
            val fresh = clientFor(cfg).fetchChannelMessages(freshInfo)
            openWindow = TheFeedMessages.initialWindow(fresh)
            cache.putLoadedChannel(cfg.domain, freshInfo, openWindow.loaded, openWindow.total)
            openMessages = TheFeedMessages.toDisplay(openWindow.loaded)
            openFromCache = false
            TheFeedStore.setLastSeenMsgId(context, cfg.domain, freshInfo.name, freshInfo.lastMsgId)
        }) { error ->
            status = when {
                error != null -> "تازه‌سازی ناموفق بود: $error"
                openFromCache -> "کانال تغییری نکرده؛ همان کش معتبر است."
                else -> "کانال به‌روز شد: ${openMessages.size} پیام آخر لود شد."
            }
        }
    }

    private fun buildSavedNotes(body: LinearLayout) {
        val inner = card(body, "پیام‌های ذخیره‌شده", Icon.FILE, "یادداشت محلی روی همین گوشی")
        val noteInput = input("یادداشت یا لینک مهم…", TheFeedStore.savedNotes(context), multiline = true)
        inner.addView(noteInput, lp(MATCH, WRAP, 10))
        inner.addView(Kit.ghostButton(context, "ذخیره یادداشت") {
            TheFeedStore.setSavedNotes(context, noteInput.text.toString())
            onToast("ذخیره شد.")
        }, lp(MATCH, WRAP, 10))
    }

    private fun buildLog(body: LinearLayout) {
        val lines = synchronized(logLines) { logLines.toList() }
        if (lines.isEmpty()) return
        val inner = card(body, "لاگ DNS", Icon.INFO, "آخرین رویدادهای دریافت از ریزالورها")
        inner.addView(context.tv(lines.takeLast(12).joinToString("\n"), 11f, Palette.dim, 4)
            .apply { setLineSpacing(0f, 1.3f) }, lp(MATCH, WRAP, 8))
    }

    // ============================================================ compact messages
    private fun visibleMessages(): List<TfDisplayMessage> =
        TheFeedMessages.filterNewestFirst(openMessages, searchQuery, mediaOnly)

    private fun buildMessages(): View {
        val info = openInfo!!
        val root = LinearLayout(context).apply {
            orientation = VERTICAL
            setPadding(context.dpi(20), 0, context.dpi(20), context.dpi(16))
        }
        val headRow = LinearLayout(context).apply {
            orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
        }
        headRow.addView(Kit.ghostButton(context, "بازگشت") {
            openInfo = null; openConfig = null
            openWindow = TheFeedMessages.Window(emptyList(), emptyList(), 0)
            openMessages = emptyList()
            rebuild()
        }, lp(WRAP, WRAP, right = 10))
        val titles = LinearLayout(context).apply { orientation = VERTICAL }
        titles.addView(context.tv(info.title, 16f, Palette.text, 2).apply { maxLines = 1 })
        titles.addView(context.tv(
            "@${info.name} • ${openMessages.size} پیام لودشده از ${openWindow.total}" +
                (openConfig?.let { " • پروفایل ${it.displayName} (${it.domain})" } ?: "") +
                (if (openFromCache) " • از کش" else " • تازه از DNS"),
            11.5f, Palette.muted, 0
        ).apply { maxLines = 1 }, lp(MATCH, WRAP, 2))
        headRow.addView(titles, LinearLayout.LayoutParams(0, WRAP, 1f))
        root.addView(headRow, lp(MATCH, WRAP, 12))

        val searchRow = LinearLayout(context).apply {
            orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
        }
        val search = input("جستجو در پیام‌ها…", searchQuery)
        searchRow.addView(search, LinearLayout.LayoutParams(0, context.dpi(48), 1f))
        searchRow.addView(Kit.chip(context, "فقط رسانه", mediaOnly) {
            mediaOnly = !mediaOnly
            rebuild()
        }, lp(WRAP, WRAP, left = 8))
        root.addView(searchRow, lp(MATCH, WRAP, 10))
        search.setOnEditorActionListener { _, _, _ ->
            searchQuery = search.text.toString().trim()
            rebuild()
            true
        }

        // Only loaded messages exist here (20 first, +20 per button tap);
        // search/filter run over the loaded window.
        val visible = visibleMessages()
        if (visible.isEmpty()) {
            root.addView(Kit.stateView(
                context, Kit.StateKind.EMPTY, "پیامی نیست",
                if (searchQuery.isNotBlank() || mediaOnly) "جستجو/فیلتر نتیجه‌ای نداشت."
                else "این کانال هنوز پیامی ندارد."
            ), lp(MATCH, WRAP, 14))
        } else {
            val list = ListView(context).apply {
                divider = null
                dividerHeight = 0
                isVerticalScrollBarEnabled = false
                overScrollMode = View.OVER_SCROLL_NEVER
                clipToPadding = false
                setPadding(0, context.dpi(4), 0, context.dpi(4))
            }
            // No auto-load on scroll: older messages load only from the
            // button at the end of the list, 20 at a time.
            val adapter = MessageAdapter(visible, openWindow.hasOlder)
            messageAdapter = adapter
            list.adapter = adapter
            root.addView(list, LinearLayout.LayoutParams(MATCH, 0, 1f))
            root.addView(context.tv(
                "نمایش ${visible.size} پیام لودشده از ${openWindow.total} (جدیدترین اول)",
                11f, Palette.dim, 0
            ).apply { gravity = Gravity.CENTER }, lp(MATCH, WRAP, 6))
        }

        if (info.canSend) {
            val sendInput = input("پیام به ${info.title}… (از حساب اپراتور سرور ارسال می‌شود)")
            root.addView(sendInput, lp(MATCH, context.dpi(52), 10))
            root.addView(Kit.primaryButton(context, "ارسال از مسیر DNS") {
                val text = sendInput.text.toString().trim()
                if (text.isBlank()) return@primaryButton
                val origin = openConfig
                runIo({
                    val dns = origin?.let { clientFor(it) }
                        ?: throw TfDnsException("no origin config")
                    dns.sendMessage(info.index, text)
                }) { error ->
                    status = if (error != null) "ارسال نشد: $error"
                    else "پیام ارسال شد؛ با تازه‌سازی در فید دیده می‌شود."
                }
            }, lp(MATCH, WRAP, 8))
        }
        return root
    }

    private inner class MessageAdapter(
        private val items: List<TfDisplayMessage>,
        private val hasOlder: Boolean
    ) : BaseAdapter() {
        override fun getCount(): Int = items.size + if (hasOlder) 1 else 0
        override fun getItem(position: Int): Any =
            if (position < items.size) items[position] else "older"
        override fun getItemId(position: Int): Long =
            if (position < items.size) items[position].id else -1L
        override fun hasStableIds(): Boolean = true

        override fun getView(position: Int, convertView: View?, parent: ViewGroup?): View {
            val holder = (convertView as? LinearLayout) ?: LinearLayout(context).apply {
                orientation = VERTICAL
            }
            holder.removeAllViews()
            if (position >= items.size) {
                val remaining = openWindow.olderRemaining
                val next = minOf(TheFeedMessages.PAGE_SIZE, remaining)
                holder.addView(
                    Kit.ghostButton(
                        context,
                        if (busy) "در حال لود…"
                        else "$next پیام قبلی‌تر را لود کن ($remaining مانده)"
                    ) { if (!busy) loadOlderMessages() },
                    lp(MATCH, WRAP, 10)
                )
                return holder
            }
            holder.addView(messageBubble(items[position]), lp(MATCH, WRAP, 8))
            return holder
        }
    }

    private fun messageBubble(msg: TfDisplayMessage): View {
        val box = LinearLayout(context).apply {
            orientation = VERTICAL
            setPadding(context.dpi(12), context.dpi(9), context.dpi(12), context.dpi(9))
            background = Palette.glass(context, 16f)
        }
        val meta = listOf(
            "#${msg.id}",
            TheFeedMessages.formatTimestamp(msg.timestamp)
        ).filter { it.isNotBlank() }.joinToString(" • ")
        box.addView(context.tv(meta, 10.5f, Palette.dim, 1))
        for (media in msg.allMedia) {
            box.addView(mediaRow(msg, media), lp(MATCH, WRAP, 8))
        }
        if (msg.text.isNotBlank()) {
            val expanded = msg.id in expandedIds
            val collapsible = TheFeedMessages.needsCollapse(msg.text)
            box.addView(context.tv(
                if (collapsible && !expanded) TheFeedMessages.collapsedText(msg.text) else msg.text,
                13.5f, Palette.text, 0
            ).apply {
                setLineSpacing(0f, 1.3f)
                textDirection = View.TEXT_DIRECTION_FIRST_STRONG
            }, lp(MATCH, WRAP, 8))
            if (collapsible) {
                box.addView(context.tv(
                    if (expanded) "بستن" else "ادامه", 12.5f, Palette.accent, 2
                ).apply {
                    isClickable = true
                    setPadding(0, context.dpi(4), 0, context.dpi(2))
                    setOnClickListener {
                        if (expanded) expandedIds.remove(msg.id) else expandedIds.add(msg.id)
                        messageAdapter?.notifyDataSetChanged()
                    }
                }, lp(WRAP, WRAP, 4))
            }
        }
        return box
    }

    private fun mediaKey(meta: TfMediaMeta): String =
        "${openConfig?.domain}:${meta.size}:${meta.crc32}"

    private fun mediaRow(msg: TfDisplayMessage, meta: TfMediaMeta): View {
        val cfg = openConfig
        val key = mediaKey(meta)
        val bitmap = mediaBitmaps[key]
        val isImage = meta.tag == "[IMAGE]" || meta.tag == "[STICKER]" || meta.tag == "[GIF]"
        if (isImage && bitmap != null) {
            return ImageView(context).apply {
                scaleType = ImageView.ScaleType.CENTER_CROP
                adjustViewBounds = true
                background = Palette.glass(context, 12f)
                clipToOutline = true
                setImageBitmap(bitmap)
                contentDescription = TheFeedMessages.mediaLabel(meta.tag)
                isClickable = true
                setOnClickListener { openMediaFile(cfg, meta) }
            }.also { it.layoutParams = lp(MATCH, context.dpi(180)) }
        }
        val row = LinearLayout(context).apply {
            orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            setPadding(context.dpi(10), context.dpi(8), context.dpi(10), context.dpi(8))
            background = Palette.glass(context, 12f)
        }
        if (isImage && bitmap == null) {
            // Compact thumbnail placeholder until the user taps to download.
            val thumb = ImageView(context).apply {
                scaleType = ImageView.ScaleType.CENTER_CROP
                background = GradientDrawable().apply {
                    setColor(Palette.olive); cornerRadius = context.dp(10f)
                }
            }
            row.addView(thumb, lp(context.dpi(56), context.dpi(56), right = 10))
        }
        val texts = LinearLayout(context).apply { orientation = VERTICAL }
        val relayLabel = when {
            meta.hasRelay(0) && meta.hasRelay(1) -> "DNS + گیت‌هاب"
            meta.hasRelay(0) -> "از DNS"
            meta.hasRelay(1) -> "از رله گیت‌هاب (HTTPS)"
            else -> "بدون رله دانلود"
        }
        texts.addView(context.tv(
            TheFeedMessages.mediaLabel(meta.tag) +
                (if (meta.filename.isNotBlank()) " • ${meta.filename}" else ""),
            13f, Palette.text, 2
        ).apply { maxLines = 1 })
        texts.addView(context.tv(
            listOf(TheFeedMessages.formatSize(meta.size), relayLabel)
                .filter { it.isNotBlank() }.joinToString(" • "),
            11f, Palette.muted, 0
        ), lp(MATCH, WRAP, 2))
        row.addView(texts, LinearLayout.LayoutParams(0, WRAP, 1f))
        val downloading = key in mediaBusy
        row.addView(Kit.pill(
            context,
            when {
                downloading -> "در حال دانلود…"
                !meta.hasAnyRelay -> "غیرقابل دانلود"
                else -> "دانلود"
            },
            if (meta.hasAnyRelay) Palette.accent else Palette.dim
        ), lp(WRAP, WRAP, left = 8))
        if (meta.hasAnyRelay && !downloading) {
            row.isClickable = true
            row.setOnClickListener { downloadMedia(cfg, meta) }
            row.pressable(0.98f)
        }
        return row
    }

    private fun downloadMedia(cfg: TheFeedConfig?, meta: TfMediaMeta) {
        if (cfg == null) return
        val key = mediaKey(meta)
        val settings = TheFeedStore.clientSettings(context)
        mediaBusy.add(key)
        messageAdapter?.notifyDataSetChanged()
        io.execute {
            var error: String? = null
            var bytes: ByteArray? = cache.getMedia(cfg.domain, meta)
            if (bytes == null) {
                try {
                    val dns = clientFor(cfg)
                    val relayRepo = relayRepoByDomain[cfg.domain].orEmpty()
                    bytes = when {
                        meta.hasRelay(0) && settings.mediaDnsRelay ->
                            dns.fetchMediaDns(meta) { done, total ->
                                log("media ${meta.filename} $done/$total blocks")
                            }
                        meta.hasRelay(1) && settings.mediaGitHubRelay && relayRepo.isNotBlank() ->
                            dns.fetchMediaGitHub(meta, relayRepo)
                        meta.hasRelay(1) && !settings.mediaGitHubRelay ->
                            throw TfDnsException(
                                "این رسانه فقط روی رله گیت‌هاب است؛ در تنظیمات فعالش کن (HTTPS جدا از DNS)."
                            )
                        meta.hasRelay(0) && !settings.mediaDnsRelay ->
                            throw TfDnsException("رله DNS رسانه در تنظیمات خاموش است.")
                        else -> throw TfDnsException("رله‌ای برای این رسانه در دسترس نیست.")
                    }
                    cache.putMedia(cfg.domain, meta, bytes, settings.cacheCapMb)
                } catch (e: Throwable) {
                    error = e.message
                }
            }
            val result = bytes
            main.post {
                mediaBusy.remove(key)
                if (result != null) {
                    val bmp = if (result.size <= 12 * 1024 * 1024)
                        decodeDownsampled(result) else null
                    if (bmp != null) { mediaBitmaps[key] = bmp; trimBitmaps(mediaBitmaps) }
                    status = "رسانه دانلود و کش شد (${TheFeedMessages.formatSize(result.size.toLong())})."
                    if (bmp == null) openMediaFile(cfg, meta)
                } else {
                    status = "دانلود رسانه ناموفق بود: $error"
                }
                rebuild()
            }
        }
    }

    private fun openMediaFile(cfg: TheFeedConfig?, meta: TfMediaMeta) {
        if (cfg == null) return
        val bytes = cache.getMedia(cfg.domain, meta)
        if (bytes == null) {
            downloadMedia(cfg, meta)
            return
        }
        io.execute {
            val name = meta.filename.ifBlank {
                "thefeed-${meta.crc32.toString(16)}" + when (meta.tag) {
                    "[IMAGE]" -> ".jpg"; "[VIDEO]" -> ".mp4"; "[AUDIO]" -> ".mp3"
                    "[GIF]" -> ".gif"; else -> ".bin"
                }
            }
            val dir = File(context.getExternalFilesDir(null), "thefeed").apply { mkdirs() }
            val file = File(dir, name)
            file.writeBytes(bytes)
            main.post {
                val uri = Uri.fromFile(file)
                val mime = when {
                    name.endsWith(".jpg") || name.endsWith(".jpeg") -> "image/jpeg"
                    name.endsWith(".png") -> "image/png"
                    name.endsWith(".gif") -> "image/gif"
                    name.endsWith(".mp4") -> "video/mp4"
                    name.endsWith(".mp3") -> "audio/mpeg"
                    else -> "*/*"
                }
                runCatching {
                    context.startActivity(Intent(Intent.ACTION_VIEW).apply {
                        setDataAndType(uri, mime)
                        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    })
                }.onFailure { onToast("فایل ذخیره شد: ${file.absolutePath}") }
            }
        }
    }

    // ============================================================ mirror (HTTPS, separate)
    private fun buildMirror(body: LinearLayout) {
        val open = mirrorOpen
        if (open != null) { buildMirrorPosts(body, open); return }
        val inner = card(body, "میرور کانال‌ها (HTTPS)", Icon.MIRROR,
            "خواندن فقط‌خواندنی کانال عمومی از پیش‌نمایش وب تلگرام (t.me/s) — " +
                "این مسیر جدا از فید DNS است و اینترنت معمولی می‌خواهد")
        val mine = TheFeedStore.mirrorChannels(context)
        for (name in mine) {
            val row = LinearLayout(context).apply {
                orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
                setPadding(context.dpi(12), context.dpi(10), context.dpi(12), context.dpi(10))
                background = Palette.glass(context, 16f)
                isClickable = true
                setOnClickListener { openMirrorChannel(name) }
                pressable(0.98f)
            }
            val texts = LinearLayout(context).apply { orientation = VERTICAL }
            texts.addView(context.tv(name, 14.5f, Palette.text, 2).apply { maxLines = 1 })
            texts.addView(context.tv("@$name • میرور HTTPS", 11.5f, Palette.muted, 0),
                lp(MATCH, WRAP, 3))
            row.addView(texts, LinearLayout.LayoutParams(0, WRAP, 1f))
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
            openMirrorChannel(name)
        }, lp(MATCH, WRAP, 10))
    }

    private fun openMirrorChannel(name: String) {
        mirrorExpanded.clear()
        mirrorHasOlder = false
        runIo({
            // Only the newest 20 posts; older ones load 20 at a time.
            val page = TelegramPreview.fetchChannel(name, limit = TheFeedMessages.PAGE_SIZE)
            mirrorOpen = page
            mirrorHasOlder = page.posts.size >= TheFeedMessages.PAGE_SIZE
        }) { error ->
            status = if (error != null) "میرور خوانده نشد: $error" else ""
        }
    }

    /** Button at the end of the mirror list: next 20 older posts. */
    private fun loadOlderMirrorPosts() {
        val open = mirrorOpen ?: return
        val oldestId = open.posts.minOfOrNull { it.id } ?: return
        runIo({
            val page = TelegramPreview.fetchChannel(
                open.username, limit = TheFeedMessages.PAGE_SIZE, beforeId = oldestId
            )
            val known = open.posts.map { it.id }.toHashSet()
            val older = page.posts.filter { it.id !in known }
            mirrorHasOlder = older.size >= TheFeedMessages.PAGE_SIZE
            if (older.isNotEmpty()) {
                val merged = (older + open.posts).sortedBy { it.id }
                mirrorOpen = open.copy(posts = merged, postCount = merged.size)
            }
        }) { error ->
            status = if (error != null) "لود پست‌های قبلی ناموفق بود: $error" else ""
        }
    }

    private fun buildMirrorPosts(body: LinearLayout, ch: FeedChannel) {
        body.addView(Kit.ghostButton(context, "بازگشت به فهرست میرور") {
            mirrorOpen = null; rebuild()
        }, lp(MATCH, WRAP, 14))
        val inner = card(body, ch.title, Icon.MIRROR,
            "@${ch.username} • میرور HTTPS (t.me/s)" +
                (if (ch.description.isNotBlank()) " • ${ch.description}" else ""))
        // ch.posts holds only loaded posts (20 first, +20 per tap);
        // media images are fetched only for these.
        val posts = ch.posts.reversed()
        if (posts.isEmpty()) {
            inner.addView(Kit.stateView(context, Kit.StateKind.EMPTY, "پستی نیست",
                "پیش‌نمایش عمومی برای این کانال پستی برنگرداند."), lp(MATCH, WRAP, 10))
        }
        for (post in posts) {
            inner.addView(mirrorPostView(post), lp(MATCH, WRAP, 10))
        }
        if (mirrorHasOlder) {
            inner.addView(Kit.ghostButton(
                context,
                if (busy) "در حال لود…" else "${TheFeedMessages.PAGE_SIZE} پست قبلی‌تر را لود کن"
            ) { if (!busy) loadOlderMirrorPosts() }, lp(MATCH, WRAP, 10))
        }
        inner.addView(Kit.ghostButton(context, "باز کردن کانال در تلگرام") {
            openExternal("https://t.me/${ch.username}")
        }, lp(MATCH, WRAP, 10))
    }

    private fun mirrorPostView(post: FeedPost): View {
        val box = LinearLayout(context).apply {
            orientation = VERTICAL
            setPadding(context.dpi(12), context.dpi(9), context.dpi(12), context.dpi(9))
            background = Palette.glass(context, 16f)
        }
        val meta = listOf(
            post.date.take(16).replace('T', ' '),
            if (post.views.isNotBlank()) "بازدید ${post.views}" else ""
        ).filter { it.isNotBlank() }.joinToString(" • ")
        if (meta.isNotBlank()) box.addView(context.tv(meta, 10.5f, Palette.dim, 1))
        for ((type, url) in post.media.take(4)) {
            if (type == "photo") {
                val img = ImageView(context).apply {
                    scaleType = ImageView.ScaleType.CENTER_CROP
                    adjustViewBounds = true
                    background = Palette.glass(context, 12f)
                    clipToOutline = true
                    isClickable = true
                    contentDescription = "Photo"
                    setOnClickListener { openExternal(url) }
                }
                box.addView(img, lp(MATCH, context.dpi(160), 8))
                loadImage(url, img)
            } else {
                box.addView(Kit.ghostButton(context, "ویدیو را باز کن") { openExternal(url) },
                    lp(MATCH, WRAP, 8))
            }
        }
        if (post.text.isNotBlank()) {
            val expanded = post.id in mirrorExpanded
            val collapsible = TheFeedMessages.needsCollapse(post.text)
            box.addView(context.tv(
                if (collapsible && !expanded) TheFeedMessages.collapsedText(post.text) else post.text,
                13.5f, Palette.text, 0
            ).apply {
                setLineSpacing(0f, 1.3f)
                textDirection = View.TEXT_DIRECTION_FIRST_STRONG
            }, lp(MATCH, WRAP, 8))
            if (collapsible) {
                box.addView(context.tv(if (expanded) "بستن" else "ادامه", 12.5f, Palette.accent, 2)
                    .apply {
                        isClickable = true
                        setOnClickListener {
                            if (expanded) mirrorExpanded.remove(post.id)
                            else mirrorExpanded.add(post.id)
                            rebuild()
                        }
                    }, lp(WRAP, WRAP, 4))
            }
        }
        return box
    }

    // ============================================================ chat
    private fun buildChat(body: LinearLayout) {
        val contact = chatContact
        if (contact != null) { buildConversation(body, contact); return }
        val cfg = TheFeedStore.activeConfig(context)
        val address = TheFeedStore.chatAddress(context)
        val inner = card(body, "چت رمزنگاری‌شده", Icon.CHAT,
            "پیام‌ها سرتاسری رمز می‌شوند؛ صندوق پستی فقط داده مبهم نگه می‌دارد.")
        if (cfg != null) {
            val chatLine = when {
                cfg.serverKeyState == "invalid" ->
                    "کلید سرور (sk) این کانفیگ معتبر نیست؛ چت fail-closed می‌ماند."
                metadata?.chatAvailable == true ->
                    "سرور ${cfg.domain} چت را در متادیتا اعلام کرده" +
                        (if (cfg.chatDomains.isNotEmpty())
                            " (دامنه چت: ${cfg.chatDomains.joinToString(", ")})" else "") + "."
                metadata != null ->
                    "سرور ${cfg.domain} در متادیتا چت اعلام نکرده؛ صندوق زیر مال سرور TirexNet Feed است."
                else -> "وضعیت چت سرور بعد از خواندن فید مشخص می‌شود."
            }
            inner.addView(Kit.noteCard(context, chatLine), lp(MATCH, WRAP, 10))
        }
        inner.addView(Kit.eyebrow(context, "آدرس من"), lp(MATCH, WRAP, 12))
        inner.addView(context.tv(address, 12f, Palette.text, 4).apply {
            setLineSpacing(0f, 1.25f)
        }, lp(MATCH, WRAP, 6))
        inner.addView(Kit.ghostButton(context, "کپی آدرس من") { copy("chat address", address) },
            lp(MATCH, WRAP, 10))
        inner.addView(Kit.noteCard(context,
            "آدرس را خارج از این چت به مخاطب بده. کد بازیابی هویت توست؛ آن را به کسی نده."),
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

        val contactsBox = card(body, "مخاطب‌ها", Icon.PROFILE)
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
            texts.addView(context.tv(addr.take(24) + "…", 11f, Palette.muted, 4)
                .apply { maxLines = 1 }, lp(MATCH, WRAP, 3))
            row.addView(texts, LinearLayout.LayoutParams(0, WRAP, 1f))
            row.addView(IconView(context, Icon.CHEVRON, Palette.dim),
                lp(context.dpi(18), context.dpi(18)))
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

    private fun buildConversation(body: LinearLayout, contact: Pair<String, String>) {
        val (name, addr) = contact
        body.addView(Kit.ghostButton(context, "بازگشت به مخاطب‌ها") {
            chatContact = null; rebuild()
        }, lp(MATCH, WRAP, 14))
        val inner = card(body, name, Icon.CHAT,
            "اثر انگشت امنیتی: ${TheFeedCrypto.fingerprint(TheFeedStore.chatSeed(context), addr)}")
        val history = TheFeedStore.chatHistory(context, addr)
        if (history.length() == 0) {
            inner.addView(context.tv("هنوز پیامی نیست. اولین پیام را بفرست.",
                12.5f, Palette.muted, 0), lp(MATCH, WRAP, 10))
        }
        val start = maxOf(0, history.length() - 100)
        for (i in start until history.length()) {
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
                TheFeedStore.appendChat(context, addr, true, text,
                    System.currentTimeMillis() / 1000, id)
            }) { error ->
                status = if (error != null) "ارسال نشد: $error" else "پیام ذخیره شد (✓)."
            }
        }, lp(MATCH, WRAP, 10))
        inner.addView(Kit.ghostButton(context, "دریافت پیام‌های تازه") { refreshInbox() },
            lp(MATCH, WRAP, 10))
        inner.addView(Kit.ghostButton(context, "حذف این مخاطب") {
            TheFeedStore.setContacts(context,
                TheFeedStore.contacts(context).filter { it.second != addr })
            chatContact = null
            status = "مخاطب حذف شد."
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
                    TheFeedCrypto.decrypt(TheFeedStore.chatSeed(context), from,
                        o.optString("ciphertext_b64"))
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
            if (info != null) main.post {
                telegramInfo = info
                if (section == "telegram") rebuild()
            }
        }
    }

    private fun buildTelegram(body: LinearLayout) {
        val cfg = TheFeedStore.activeConfig(context)
        val meta = metadata
        val mtprotoOn = meta?.mtprotoAvailable == true ||
            telegramInfo?.optBoolean("mtproto_over_dns") == true
        val inner = card(body, "تلگرام", Icon.TELEGRAM,
            if (mtprotoOn) "سرور تلگرام روی DNS (MTProto) را فعال اعلام کرده است."
            else "فید و میرور کار می‌کنند؛ ورود با حساب تلگرام روی DNS روی این سرور فعال نیست.")
        if (cfg != null) {
            inner.addView(context.tv(
                "کانفیگ فعال: ${cfg.displayName}\nدامنه فید: ${cfg.domain}" +
                    (if (cfg.extraDomains.isNotEmpty())
                        "\nدامنه‌های اضافه فید: ${cfg.extraDomains.joinToString(", ")}" else "") +
                    (if (cfg.chatDomains.isNotEmpty())
                        "\nدامنه چت: ${cfg.chatDomains.joinToString(", ")}" else "") +
                    (if (cfg.mtprotoDomains.isNotEmpty())
                        "\nدامنه تلگرام (MTProto): ${cfg.mtprotoDomains.joinToString(", ")}" else "") +
                    (if (meta != null)
                        "\nمتادیتا: چت=${meta.chatAvailable} • MTProto=${meta.mtprotoAvailable}" +
                            " • لاگین سرور=${meta.telegramLoggedIn}"
                    else ""),
                12.5f, Palette.muted, 0
            ).apply { setLineSpacing(0f, 1.3f) }, lp(MATCH, WRAP, 12))
        } else {
            inner.addView(context.tv(
                "کانفیگ TheFeed وارد نشده؛ از تنظیمات ایمپورت کن.",
                12.5f, Palette.muted, 0), lp(MATCH, WRAP, 12))
        }
        if (!mtprotoOn) {
            inner.addView(Kit.noteCard(context,
                "تا وقتی سرور در متادیتا MTProto اعلام نکند و ساب‌دامین اختصاصی نداشته باشد، " +
                    "ورود تلگرام روی DNS را جعلی نشان نمی‌دهیم. تلگرام وب زیر مسیر HTTPS جداست."),
                lp(MATCH, WRAP, 10))
        }
        inner.addView(Kit.primaryButton(context, "باز کردن تلگرام") {
            val tg = Intent(Intent.ACTION_VIEW, Uri.parse("tg://resolve?domain=networkti"))
            try { context.startActivity(tg) } catch (_: Throwable) {
                openExternal("https://t.me/networkti")
            }
        }, lp(MATCH, WRAP, 14))
        inner.addView(Kit.ghostButton(context,
            if (showWebTelegram) "بستن تلگرام وب" else "تلگرام وب داخل TirexNet (HTTPS)") {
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
                "تلگرام وب رسمی است؛ ورود با شماره خودت انجام می‌شود و TirexNet رمزت را نمی‌بیند."),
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

    // ============================================================ resolvers
    private fun probeResolvers() {
        val cfg = TheFeedStore.activeConfig(context)
        if (cfg == null) {
            status = "برای تست واقعی (متادیتای کانفیگ) اول کانفیگ ایمپورت کن."
            rebuild()
            return
        }
        runIo({
            val dns = client() ?: throw TfDnsException("no active config")
            resolverResults = dns.probeAll(
                timeoutMs = 6000,
                onProgress = { done, total, healthy ->
                    log("resolver probe $done/$total healthy=$healthy")
                }
            )
        }) { error ->
            val healthy = resolverResults.count { it.healthy == true }
            status = if (error != null) "تست ریزالور ناموفق: $error"
            else "تست تمام شد: $healthy از ${resolverResults.size} ریزالور " +
                "متادیتای ${cfg.domain} را برگرداندند و رمزگشایی شد. سالم‌ها فعال شدند."
        }
    }

    private fun buildResolvers(body: LinearLayout) {
        val cfg = TheFeedStore.activeConfig(context)
        val (effective, fromConfig) = TheFeedStore.effectiveResolvers(context, cfg)
        val inner = card(body, "بانک ریزالور", Icon.GLOBE,
            when {
                cfg != null && fromConfig ->
                    "ریزالورهای خود کانفیگ (r=) استفاده می‌شوند؛ امتیاز بر اساس موفقیت و تأخیر است."
                cfg != null ->
                    "کانفیگ r= ندارد؛ بانک مشترک زیر استفاده می‌شود."
                else -> "بانک مشترک؛ با ایمپورت کانفیگ، ریزالورهای خودش (r=) اولویت دارند."
            })
        val board = client()?.scoreboard()
            ?: effective.map { addr ->
                val stat = TheFeedStore.resolverStats(context)[TheFeedDnsClient.normalizeResolver(addr)]
                    ?: TfResolverStat()
                TfResolverInfo(addr, stat.score(), stat.success, stat.failure, stat.avgLatencyMs, null)
            }.sortedByDescending { it.score }
        val probed = resolverResults.associateBy { it.address }
        if (board.isEmpty()) {
            inner.addView(Kit.stateView(context, Kit.StateKind.EMPTY, "ریزالوری نیست",
                "ریزالور اضافه کن؛ فید بدون ریزالور خوانده نمی‌شود."), lp(MATCH, WRAP, 10))
        }
        for (info in board) {
            val row = LinearLayout(context).apply {
                orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
                setPadding(context.dpi(12), context.dpi(9), context.dpi(12), context.dpi(9))
                background = Palette.glass(context, 16f)
            }
            val texts = LinearLayout(context).apply { orientation = VERTICAL }
            texts.addView(context.tv(info.address.removeSuffix(":53"), 13.5f, Palette.text, 4))
            texts.addView(context.tv(
                "امتیاز %.3f • موفق ${info.success} • ناموفق ${info.failure}".format(info.score) +
                    (info.avgLatencyMs?.let { " • میانگین $it ms" } ?: ""),
                11f, Palette.muted, 0
            ), lp(MATCH, WRAP, 2))
            row.addView(texts, LinearLayout.LayoutParams(0, WRAP, 1f))
            val healthy = probed[info.address]?.healthy ?: info.healthy
            if (healthy != null) {
                row.addView(Kit.pill(context,
                    if (healthy) "سالم" else "بی‌پاسخ",
                    if (healthy) Palette.mint else Palette.red), lp(WRAP, WRAP, right = 8))
            }
            if (!fromConfig) {
                row.addView(Kit.iconButton(context, Icon.TRASH, "Remove ${info.address}") {
                    TheFeedStore.setResolvers(
                        context,
                        TheFeedStore.resolvers(context) - info.address.removeSuffix(":53") - info.address
                    )
                    rebuild()
                }, lp(context.dpi(40), context.dpi(40)))
            }
            inner.addView(row, lp(MATCH, WRAP, 10))
        }
        inner.addView(Kit.primaryButton(context, "تست همه با متادیتای کانفیگ") {
            probeResolvers()
        }, lp(MATCH, WRAP, 12))
        inner.addView(Kit.ghostButton(context, "پاک کردن آمار امتیازها") {
            TheFeedStore.clearResolverStats(context)
            closeClients()
            status = "آمار ریزالورها پاک شد."
            rebuild()
        }, lp(MATCH, WRAP, 10))

        if (!fromConfig) {
            val addInput = input("ریزالور تازه، مثل 8.8.8.8 یا 8.8.8.8:53")
            inner.addView(addInput, lp(MATCH, context.dpi(52), 12))
            inner.addView(Kit.ghostButton(context, "افزودن به بانک") {
                val addr = addInput.text.toString().trim()
                if (!addr.matches(Regex("[0-9.]+(:\\d+)?"))) {
                    onToast("ریزالور باید IPv4 یا IPv4:port باشد."); return@ghostButton
                }
                TheFeedStore.setResolvers(context, TheFeedStore.resolvers(context) + addr)
                rebuild()
            }, lp(MATCH, WRAP, 10))
            if (cfg != null) {
                inner.addView(Kit.ghostButton(context, "اعمال بانک روی کانفیگ (r=)") {
                    val updated = cfg.copy(resolvers = TheFeedStore.resolvers(context)).build()
                    TheFeedStore.setActiveConfig(context, updated)
                    onImportConfig(updated)
                    status = "بانک ریزالور داخل کانفیگ نوشته شد."
                    rebuild()
                }, lp(MATCH, WRAP, 10))
            }
        } else if (cfg != null) {
            inner.addView(Kit.ghostButton(context, "کپی ریزالورهای کانفیگ به بانک مشترک") {
                TheFeedStore.setResolvers(
                    context, (TheFeedStore.resolvers(context) + cfg.resolvers).distinct()
                )
                status = "به بانک مشترک اضافه شدند؛ کانفیگ دست نخورده ماند."
                rebuild()
            }, lp(MATCH, WRAP, 10))
        }

        // Named lists + import/export
        val listsBox = card(body, "لیست‌های نام‌دار", Icon.FILE,
            "بانک فعلی را با اسم ذخیره کن یا لیستی را روی بانک اعمال کن")
        for ((name, list) in TheFeedStore.resolverLists(context)) {
            val row = LinearLayout(context).apply {
                orientation = HORIZONTAL; gravity = Gravity.CENTER_VERTICAL
            }
            row.addView(context.tv("$name (${list.size})", 13.5f, Palette.text, 2),
                LinearLayout.LayoutParams(0, WRAP, 1f))
            row.addView(Kit.ghostButton(context, "اعمال") {
                TheFeedStore.setResolvers(context, list)
                status = "لیست $name روی بانک اعمال شد."
                rebuild()
            }, lp(WRAP, WRAP, right = 8))
            row.addView(Kit.iconButton(context, Icon.TRASH, "Delete $name") {
                TheFeedStore.setResolverList(context, name, null)
                rebuild()
            }, lp(context.dpi(40), context.dpi(40)))
            listsBox.addView(row, lp(MATCH, WRAP, 10))
        }
        val listName = input("اسم لیست تازه")
        listsBox.addView(listName, lp(MATCH, context.dpi(52), 12))
        listsBox.addView(Kit.ghostButton(context, "ذخیره بانک فعلی با این اسم") {
            val name = listName.text.toString().trim()
            if (name.isBlank()) { onToast("اسم لیست را بنویس."); return@ghostButton }
            TheFeedStore.setResolverList(context, name, TheFeedStore.resolvers(context))
            rebuild()
        }, lp(MATCH, WRAP, 10))
        val importBox = input("ایمپورت ریزالورها (هر خط یا کاما یک IP)", multiline = true)
        listsBox.addView(importBox, lp(MATCH, WRAP, 12))
        listsBox.addView(Kit.ghostButton(context, "ایمپورت به بانک") {
            val found = Regex("[0-9]{1,3}(\\.[0-9]{1,3}){3}(:[0-9]+)?")
                .findAll(importBox.text.toString()).map { it.value }.toList()
            if (found.isEmpty()) { onToast("IP معتبری پیدا نشد."); return@ghostButton }
            TheFeedStore.setResolvers(
                context, (TheFeedStore.resolvers(context) + found).distinct()
            )
            status = "${found.size} ریزالور به بانک اضافه شد."
            rebuild()
        }, lp(MATCH, WRAP, 10))
        listsBox.addView(Kit.ghostButton(context, "کپی بانک (اکسپورت)") {
            copy("resolvers", TheFeedStore.resolvers(context).joinToString("\n"))
        }, lp(MATCH, WRAP, 10))

        // Scanner: probe a /24 with the config metadata query.
        val scan = card(body, "اسکنر ریزالور", Icon.SEARCH,
            "یک شبکه /24 را با کوئری متادیتای همین کانفیگ بررسی می‌کند؛ " +
                "فقط ریزالوری سالم حساب می‌شود که پاسخ رمزگشایی شود")
        val scanInput = input("پایه شبکه، مثل 5.1.0.0/24")
        scan.addView(scanInput, lp(MATCH, context.dpi(52), 10))
        scan.addView(Kit.primaryButton(context, "اسکن شبکه") {
            if (cfg == null) {
                onToast("اول کانفیگ ایمپورت کن تا اسکن با متادیتای خودش انجام شود.")
                return@primaryButton
            }
            val base = scanInput.text.toString().trim().substringBefore('/')
            val parts = base.split(".")
            if (parts.size != 4 || parts.any { it.toIntOrNull() !in 0..255 }) {
                onToast("پایه شبکه معتبر نیست."); return@primaryButton
            }
            val prefix = parts.take(3).joinToString(".")
            runIo({
                val dns = client() ?: throw TfDnsException("no active config")
                val pool = Executors.newFixedThreadPool(32)
                try {
                    val futures = (1..254).map { host ->
                        pool.submit<TfResolverInfo> {
                            dns.probeResolver("$prefix.$host", timeoutMs = 900)
                        }
                    }
                    val found = futures.mapNotNull {
                        runCatching { it.get() }.getOrNull()
                    }.filter { it.healthy == true }.sortedByDescending { it.score }
                    resolverResults = found
                    if (found.isNotEmpty()) {
                        TheFeedStore.setResolvers(
                            context,
                            (found.map { it.address.removeSuffix(":53") } +
                                TheFeedStore.resolvers(context)).distinct()
                        )
                    }
                } finally {
                    pool.shutdown()
                }
            }) { error ->
                status = if (error != null) "اسکن ناموفق: $error"
                else "اسکن تمام شد؛ ${resolverResults.size} ریزالور سالم پیدا و به بانک اضافه شد."
            }
        }, lp(MATCH, WRAP, 10))
        buildLog(body)
    }

    // ============================================================ settings
    private fun buildSettings(body: LinearLayout) {
        val cfg = TheFeedStore.activeConfig(context)
        val settings = TheFeedStore.clientSettings(context)

        val conn = card(body, "اتصال DNS", Icon.GLOBE,
            "حالت کوئری، scatter، ریت‌لیمیت و تایم‌اوت — مثل تنظیمات کلاینت TheFeed")
        conn.addView(Kit.eyebrow(context, "حالت کوئری"), lp(MATCH, WRAP, 10))
        conn.addView(Kit.segmented(
            context,
            listOf("single" to "تک‌لیبل (base32)", "double" to "دولیبل (hex)"),
            if (settings.queryMode == TfQueryMode.MULTI_LABEL) "double" else "single"
        ) { value ->
            TheFeedStore.setClientSettings(context, settings.copy(
                queryMode = if (value == "double") TfQueryMode.MULTI_LABEL
                else TfQueryMode.SINGLE_LABEL
            ))
            rebuild()
        }, lp(MATCH, WRAP, 8))
        val scatterInput = input("Scatter (ریزالور هم‌زمان، پیش‌فرض ۴)", settings.scatter.toString())
        val rateInput = input("ریت‌لیمیت کوئری/ثانیه (۰ = بدون سقف)",
            if (settings.rateLimitQps == 0.0) "0" else settings.rateLimitQps.toString())
        val timeoutInput = input("تایم‌اوت هر کوئری (میلی‌ثانیه)", settings.timeoutMs.toString())
        conn.addView(scatterInput, lp(MATCH, context.dpi(52), 12))
        conn.addView(rateInput, lp(MATCH, context.dpi(52), 10))
        conn.addView(timeoutInput, lp(MATCH, context.dpi(52), 10))
        val cacheShareSwitch = Kit.switchRow(context, conn,
            "کش مشترک ریزالور", "کوئری قطعی برای کانال‌های مجاز (متادیتا همیشه تازه)",
            settings.cacheShare)
        val mediaDnsSwitch = Kit.switchRow(context, conn,
            "رله رسانه از DNS", "دانلود رسانه با بلاک‌های DNS (کند ولی مقاوم)",
            settings.mediaDnsRelay)
        val mediaGhSwitch = Kit.switchRow(context, conn,
            "رله رسانه از گیت‌هاب (HTTPS)",
            "سریع ولی جدا از DNS؛ فقط وقتی پیام رسانه آن را اعلام کند",
            settings.mediaGitHubRelay)
        conn.addView(Kit.primaryButton(context, "ذخیره تنظیمات اتصال") {
            TheFeedStore.setClientSettings(context, settings.copy(
                scatter = scatterInput.text.toString().toIntOrNull()?.coerceIn(1, 16) ?: 4,
                rateLimitQps = rateInput.text.toString().toDoubleOrNull() ?: 0.0,
                timeoutMs = timeoutInput.text.toString().toIntOrNull()?.coerceIn(1000, 60000) ?: 10000,
                cacheShare = cacheShareSwitch.isChecked,
                mediaDnsRelay = mediaDnsSwitch.isChecked,
                mediaGitHubRelay = mediaGhSwitch.isChecked
            ))
            status = "تنظیمات اتصال ذخیره شد."
            rebuild()
        }, lp(MATCH, WRAP, 12))

        val cacheBox = card(body, "کش", Icon.FILE,
            "پیام‌ها و رسانه روی گوشی کش می‌شوند؛ کانال بی‌تغییر بدون کوئری DNS خوانده می‌شود")
        cacheBox.addView(context.tv(
            "حجم کش: ${TheFeedMessages.formatSize(cache.cacheSizeBytes())} • " +
                "سقف: ${settings.cacheCapMb} MB",
            12.5f, Palette.muted, 0), lp(MATCH, WRAP, 10))
        val capInput = input("سقف کش (MB)", settings.cacheCapMb.toString())
        cacheBox.addView(capInput, lp(MATCH, context.dpi(52), 10))
        cacheBox.addView(Kit.ghostButton(context, "ذخیره سقف کش") {
            val cap = capInput.text.toString().toIntOrNull()?.coerceIn(8, 1024) ?: 64
            TheFeedStore.setClientSettings(context, settings.copy(cacheCapMb = cap))
            io.execute { cache.enforceCap(cap) }
            status = "سقف کش $cap MB شد."
            rebuild()
        }, lp(MATCH, WRAP, 10))
        cacheBox.addView(Kit.ghostButton(context, "پاک کردن کش فید و رسانه") {
            io.execute { cache.clear() }
            metadata = null
            profileFeeds = feedProfiles().map { (c, a) -> TfProfileFeed(c, a) }
            status = "کش پاک شد؛ فید بعدی از DNS خوانده می‌شود."
            rebuild()
        }, lp(MATCH, WRAP, 10))

        val cfgBox = card(body, "کانفیگ‌ها", Icon.FILE,
            "thefeed://<دامنه>/<کلید>?n=&sk=&d=&r= — ریزالورها آخر می‌آیند")
        if (cfg != null) {
            cfgBox.addView(context.tv(
                "فعال: ${cfg.displayName}\nدامنه: ${cfg.domain}\n" +
                    "کلید سرور (sk): ${cfg.serverKeyState}" +
                    (if (cfg.serverKeyState == "ok") " (امضای محتوا بررسی می‌شود)" else "") + "\n" +
                    "دامنه‌های اضافه: ${cfg.extraDomains.joinToString(", ").ifBlank { "—" }}\n" +
                    "دامنه چت: ${cfg.chatDomains.joinToString(", ").ifBlank { "—" }}\n" +
                    "دامنه تلگرام: ${cfg.mtprotoDomains.joinToString(", ").ifBlank { "—" }}\n" +
                    "ریزالورهای کانفیگ: ${cfg.resolvers.joinToString(", ").ifBlank { "— (بانک مشترک)" }}",
                12.5f, Palette.muted, 0
            ).apply { setLineSpacing(0f, 1.3f) }, lp(MATCH, WRAP, 10))
            cfgBox.addView(Kit.ghostButton(context, "کپی کانفیگ فعال") {
                copy("thefeed config", TheFeedStore.activeConfigRaw(context))
            }, lp(MATCH, WRAP, 10))
            cfgBox.addView(Kit.ghostButton(context, "اتصال و خواندن فید همین کانفیگ") {
                section = "feed"
                refreshFeed()
            }, lp(MATCH, WRAP, 10))
        }
        cfgBox.addView(context.tv(
            "پروفایل‌های پیش‌فرض TheFeed (همیشه با کانفیگ فعال شما ادغام می‌شوند، " +
                "جایگزینش نمی‌شوند):\n" +
                TheFeedDefaultProfiles.configs().joinToString("\n") {
                    "• ${it.displayName} — ${it.domain}"
                },
            12.5f, Palette.muted, 0
        ).apply { setLineSpacing(0f, 1.3f) }, lp(MATCH, WRAP, 12))
        val importInput = input("thefeed://…", multiline = true)
        cfgBox.addView(importInput, lp(MATCH, WRAP, 12))
        cfgBox.addView(Kit.primaryButton(context, "ایمپورت و اتصال") {
            val raw = importInput.text.toString().trim()
            val parsed = TheFeedConfig.parse(raw)
            if (parsed == null) {
                onToast("کانفیگ معتبر نیست؛ باید thefeed://دامنه/کلید?… باشد.")
                return@primaryButton
            }
            TheFeedStore.setActiveConfig(context, raw)
            onImportConfig(raw)
            metadata = null
            loadCachedMetadata()
            section = "feed"
            status = "کانفیگ ${parsed.displayName} فعال شد؛ فید همه پروفایل‌ها از DNS خوانده می‌شود."
            refreshFeed()
        }, lp(MATCH, WRAP, 10))

        val manualDomain = input("دامنه فید (مثل t.example.com)")
        val manualKey = input("کلید / رمز کانفیگ")
        val manualSk = input("کلید سرور sk (اختیاری، base64url)")
        val manualExtra = input("دامنه‌های اضافه d (با کاما، اختیاری)")
        val manualResolvers = input("ریزالورها r (با کاما، اختیاری)")
        cfgBox.addView(manualDomain, lp(MATCH, context.dpi(52), 14))
        cfgBox.addView(manualKey, lp(MATCH, context.dpi(52), 10))
        cfgBox.addView(manualSk, lp(MATCH, context.dpi(52), 10))
        cfgBox.addView(manualExtra, lp(MATCH, context.dpi(52), 10))
        cfgBox.addView(manualResolvers, lp(MATCH, context.dpi(52), 10))
        cfgBox.addView(Kit.ghostButton(context, "ساخت، فعال‌سازی و اتصال دستی") {
            val domain = manualDomain.text.toString().trim().lowercase()
            val key = manualKey.text.toString().trim()
            if (!domain.contains('.') || key.isBlank()) {
                onToast("دامنه و کلید لازم است."); return@ghostButton
            }
            fun splitList(text: String) = text.split(",").map { it.trim() }
                .filter { it.isNotEmpty() }
            val raw = TheFeedConfig(
                scheme = "thefeed", domain = domain, key = key, nickname = domain,
                serverKey = manualSk.text.toString().trim(),
                extraDomains = splitList(manualExtra.text.toString()).map { it.lowercase() },
                resolvers = splitList(manualResolvers.text.toString())
            ).build()
            TheFeedStore.setActiveConfig(context, raw)
            onImportConfig(raw)
            metadata = null
            loadCachedMetadata()
            section = "feed"
            refreshFeed()
        }, lp(MATCH, WRAP, 10))

        if (cfg != null) {
            val admin = card(body, "مدیریت سرور (admin)", Icon.SHIELD,
                "اگر سرور با --allow-manage روشن باشد؛ دستور از مسیر DNS می‌رود")
            val adminArg = input("آرگومان (مثل @channel یا رمز\\n@channel)")
            admin.addView(adminArg, lp(MATCH, context.dpi(52), 10))
            fun adminButton(label: String, cmd: Int) {
                admin.addView(Kit.ghostButton(context, label) {
                    runIo({
                        val dns = client() ?: throw TfDnsException("no active config")
                        val result = dns.sendAdmin(cmd, adminArg.text.toString())
                        log("admin $cmd -> $result")
                    }) { error ->
                        status = if (error != null) "دستور مدیریت ناموفق: $error"
                        else "دستور مدیریت انجام شد؛ فید را تازه کن."
                    }
                }, lp(MATCH, WRAP, 10))
            }
            adminButton("افزودن کانال", 1)
            adminButton("حذف کانال", 2)
            adminButton("فهرست کانال‌ها", 3)
            adminButton("تازه‌سازی اجباری سرور", 4)
        }

        val serverBox = card(body, "سرور TirexNet Feed (میرور/چت)", Icon.SERVERS,
            "فقط برای صندوق چت و وضعیت تلگرام؛ فید کانفیگ از DNS خوانده می‌شود، نه از این API")
        val baseInput = input("آدرس پایه API", TheFeedStore.apiBase(context))
        serverBox.addView(baseInput, lp(MATCH, context.dpi(52), 10))
        serverBox.addView(Kit.primaryButton(context, "ذخیره و تست سرور") {
            TheFeedStore.setApiBase(context, baseInput.text.toString())
            runIo({
                val meta = api.meta()
                log("api meta: ${meta.optString("name")} ${meta.optString("version")}")
            }) { error ->
                status = if (error != null) "سرور پاسخ نداد: $error" else "سرور وصل است."
            }
        }, lp(MATCH, WRAP, 10))
        serverBox.addView(Kit.ghostButton(context, "برگرداندن به سرور پیش‌فرض") {
            TheFeedStore.setApiBase(context, TheFeedStore.DEFAULT_API_BASE)
            status = "آدرس پایه به سرور پیش‌فرض برگشت."
            rebuild()
        }, lp(MATCH, WRAP, 10))

        val about = card(body, "درباره", Icon.INFO)
        about.addView(context.tv(
            "بخش Telegram داخل TirexNet کلاینت واقعی TheFeed است: فید از DNS TXT با " +
                "ریزالورهای خود کانفیگ خوانده می‌شود، پیام‌ها کش و فقط هنگام تغییر " +
                "دوباره دانلود می‌شوند، رسانه با ضربه دانلود می‌شود و امضای سرور " +
                "(sk) وقتی پین شده باشد fail-closed بررسی می‌شود.\n\n" +
                "TheFeed: github.com/sartoopjj/thefeed — MIT License, " +
                "Copyright (c) 2026 Sarto. پیاده‌سازی Kotlin داخل TirexNet با پروتکل " +
                "TheFeed سازگار است تا کانفیگ‌هایش همین‌جا کار کنند.\n\n" +
                "میرور و تلگرام وب مسیرهای HTTPS جدا و برچسب‌خورده‌اند؛ فید کانفیگ " +
                "هرگز بی‌سروصدا به آن‌ها برنمی‌گردد.",
            12.5f, Palette.muted, 0
        ).apply { setLineSpacing(0f, 1.35f) }, lp(MATCH, WRAP, 10))
        about.addView(Kit.ghostButton(context, "صفحه TheFeed در گیت‌هاب") {
            openExternal("https://github.com/sartoopjj/thefeed")
        }, lp(MATCH, WRAP, 12))
    }
}
