package com.tirexnet.app.thefeed

/**
 * Compact message-list logic (pure, unit-tested): pagination over the
 * newest-first window, search/filter, long-text collapse with «ادامه»,
 * media-tag extraction and album grouping. The screen renders only the
 * visible window through a recycling ListView adapter, so a channel
 * with hundreds of cached messages stays smooth on weak phones.
 */

data class TfDisplayMessage(
    val id: Long,
    val timestamp: Long,
    val text: String,               // caption / body without the media header line
    val media: TfMediaMeta?,        // null for plain text
    val albumMedia: List<TfMediaMeta> = emptyList() // extra album items folded in
) {
    val allMedia: List<TfMediaMeta> get() = listOfNotNull(media) + albumMedia
}

object TheFeedMessages {
    const val PAGE_SIZE = 20
    const val COLLAPSE_CHARS = 280
    const val COLLAPSE_LINES = 6

    /** Convert wire messages to display messages, folding albums. */
    fun toDisplay(messages: List<TfMessage>): List<TfDisplayMessage> {
        val sorted = messages.sortedBy { it.id }
        val out = ArrayList<TfDisplayMessage>()
        var i = 0
        while (i < sorted.size) {
            val first = convert(sorted[i])
            // Album: consecutive media messages within 2 seconds with the
            // caption only on one of them fold into a single bubble.
            if (first.media != null) {
                val extras = ArrayList<TfMediaMeta>()
                var j = i + 1
                while (j < sorted.size) {
                    val next = convert(sorted[j])
                    val gap = kotlin.math.abs(sorted[j].timestamp - sorted[j - 1].timestamp)
                    if (next.media == null || gap > 2) break
                    if (next.text.isNotBlank() && first.text.isNotBlank()) break
                    extras.add(next.media)
                    j++
                }
                if (extras.isNotEmpty()) {
                    val caption = if (first.text.isNotBlank()) first.text
                    else convert(sorted[i + 1]).text
                    out.add(first.copy(text = caption, albumMedia = extras))
                    i = j
                    continue
                }
            }
            out.add(first)
            i++
        }
        return out
    }

    fun convert(message: TfMessage): TfDisplayMessage {
        val parsed = TheFeedProtocol.parseMediaText(message.text)
        return if (parsed != null) {
            TfDisplayMessage(message.id, message.timestamp, parsed.second.trim(), parsed.first)
        } else {
            TfDisplayMessage(message.id, message.timestamp, message.text.trim(), null)
        }
    }

    /** Newest first, optionally filtered by a search query. */
    fun filterNewestFirst(
        messages: List<TfDisplayMessage>, query: String, mediaOnly: Boolean = false
    ): List<TfDisplayMessage> {
        val q = query.trim()
        return messages.asReversed().filter { msg ->
            (!mediaOnly || msg.media != null) &&
                (q.isEmpty() || msg.text.contains(q, ignoreCase = true) ||
                    (msg.media?.filename?.contains(q, ignoreCase = true) == true))
        }
    }

    data class Page(
        val items: List<TfDisplayMessage>,
        val total: Int,
        val hasOlder: Boolean
    )

    /**
     * Loaded-window split for one channel: only the newest [pageSize]
     * messages are loaded (rendered, cached, media fetched); the older
     * remainder stays pending until the user taps the load-older button.
     * Both lists are ascending by id.
     */
    data class Window(
        val loaded: List<TfMessage>,
        val pendingOlder: List<TfMessage>,
        val total: Int
    ) {
        val hasOlder: Boolean get() = pendingOlder.isNotEmpty() || total > loaded.size
        val olderRemaining: Int get() = maxOf(pendingOlder.size, total - loaded.size)
    }

    fun initialWindow(all: List<TfMessage>, pageSize: Int = PAGE_SIZE): Window {
        val sorted = all.sortedBy { it.id }
        val loaded = sorted.takeLast(pageSize)
        return Window(loaded, sorted.dropLast(loaded.size), sorted.size)
    }

    /** Move the next [pageSize] older messages from pending into loaded. */
    fun loadOlder(window: Window, pageSize: Int = PAGE_SIZE): Window {
        if (window.pendingOlder.isEmpty()) return window
        val chunk = window.pendingOlder.takeLast(pageSize)
        return Window(
            loaded = chunk + window.loaded,
            pendingOlder = window.pendingOlder.dropLast(chunk.size),
            total = window.total
        )
    }

    /** First [pagesLoaded] pages of a newest-first list. */
    fun page(newestFirst: List<TfDisplayMessage>, pagesLoaded: Int, pageSize: Int = PAGE_SIZE): Page {
        val limit = (pagesLoaded.coerceAtLeast(1) * pageSize).coerceAtMost(newestFirst.size)
        return Page(
            items = newestFirst.subList(0, limit),
            total = newestFirst.size,
            hasOlder = limit < newestFirst.size
        )
    }

    fun needsCollapse(text: String): Boolean =
        text.length > COLLAPSE_CHARS || text.count { it == '\n' } >= COLLAPSE_LINES

    /** Collapsed preview cut at a word boundary, with an ellipsis. */
    fun collapsedText(text: String): String {
        if (!needsCollapse(text)) return text
        var cut = text.take(COLLAPSE_CHARS)
        val lines = cut.split("\n")
        if (lines.size > COLLAPSE_LINES) cut = lines.take(COLLAPSE_LINES).joinToString("\n")
        val lastSpace = cut.lastIndexOf(' ')
        val lastNewline = cut.lastIndexOf('\n')
        val boundary = maxOf(lastSpace, lastNewline)
        if (boundary > COLLAPSE_CHARS / 2) cut = cut.substring(0, boundary)
        return cut.trimEnd() + "…"
    }

    fun mediaLabel(tag: String): String = when (tag) {
        "[IMAGE]" -> "عکس"
        "[VIDEO]" -> "ویدیو"
        "[GIF]" -> "گیف"
        "[AUDIO]" -> "صدا"
        "[FILE]" -> "فایل"
        "[STICKER]" -> "استیکر"
        else -> "رسانه"
    }

    fun formatSize(bytes: Long): String = when {
        bytes <= 0 -> ""
        bytes < 1024 -> "$bytes B"
        bytes < 1024 * 1024 -> "%.0f KB".format(bytes / 1024.0)
        else -> "%.1f MB".format(bytes / (1024.0 * 1024.0))
    }

    fun formatTimestamp(unixSeconds: Long): String {
        if (unixSeconds <= 0) return ""
        val format = java.text.SimpleDateFormat("yyyy/MM/dd HH:mm", java.util.Locale.US)
        return format.format(java.util.Date(unixSeconds * 1000))
    }

    fun channelTypeLabel(chatType: Int): String = when (chatType) {
        1 -> "خصوصی"
        2 -> "X"
        else -> "کانال"
    }
}
