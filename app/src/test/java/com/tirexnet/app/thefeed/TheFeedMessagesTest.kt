package com.tirexnet.app.thefeed

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Compact message list: pagination, collapse, search, albums. */
class TheFeedMessagesTest {

    private fun messages(count: Int): List<TfDisplayMessage> =
        TheFeedMessages.toDisplay((1..count).map {
            TfMessage(it.toLong(), 1700000000L + it * 60, "message $it")
        })

    @Test
    fun paginationNewestFirstLoadOlder() {
        val visible = TheFeedMessages.filterNewestFirst(messages(55), "")
        assertEquals(55, visible.size)
        assertEquals(55L, visible.first().id)
        val page1 = TheFeedMessages.page(visible, 1)
        assertEquals(20, page1.items.size)
        assertTrue(page1.hasOlder)
        assertEquals(36L, page1.items.last().id)
        val page3 = TheFeedMessages.page(visible, 3)
        assertEquals(55, page3.items.size)
        assertFalse(page3.hasOlder)
        // Asking for more pages than exist is clamped.
        assertEquals(55, TheFeedMessages.page(visible, 99).items.size)
    }

    @Test
    fun loadedWindowOnlyNewest20ThenOlder20EachTap() {
        val all = (1..55).map { TfMessage(it.toLong(), 1700000000L + it, "m$it") }
        var window = TheFeedMessages.initialWindow(all)
        // Only the newest 20 are loaded; the rest stays pending.
        assertEquals(20, window.loaded.size)
        assertEquals(36L, window.loaded.first().id)
        assertEquals(55L, window.loaded.last().id)
        assertEquals(35, window.pendingOlder.size)
        assertEquals(55, window.total)
        assertTrue(window.hasOlder)
        assertEquals(35, window.olderRemaining)
        window = TheFeedMessages.loadOlder(window)
        assertEquals(40, window.loaded.size)
        assertEquals(16L, window.loaded.first().id)
        assertEquals(15, window.olderRemaining)
        window = TheFeedMessages.loadOlder(window)
        assertEquals(55, window.loaded.size)
        assertEquals(1L, window.loaded.first().id)
        assertFalse(window.hasOlder)
        // Extra taps are no-ops; small channels load whole.
        assertEquals(55, TheFeedMessages.loadOlder(window).loaded.size)
        val small = TheFeedMessages.initialWindow(all.take(7))
        assertEquals(7, small.loaded.size)
        assertFalse(small.hasOlder)
    }

    @Test
    fun searchAndMediaFilter() {
        val all = TheFeedMessages.toDisplay(listOf(
            TfMessage(1, 100, "hello world"),
            TfMessage(2, 200, "[IMAGE]10:1,0:10001:1:00000001:a.jpg\ncaption here"),
            TfMessage(3, 300, "another HELLO")
        ))
        assertEquals(
            listOf(3L, 1L),
            TheFeedMessages.filterNewestFirst(all, "hello").map { it.id }
        )
        assertEquals(
            listOf(2L),
            TheFeedMessages.filterNewestFirst(all, "", mediaOnly = true).map { it.id }
        )
        assertEquals(
            listOf(2L),
            TheFeedMessages.filterNewestFirst(all, "a.jpg").map { it.id }
        )
    }

    @Test
    fun collapseLongText() {
        val short = "کوتاه"
        assertFalse(TheFeedMessages.needsCollapse(short))
        assertEquals(short, TheFeedMessages.collapsedText(short))
        val long = (1..80).joinToString(" ") { "word$it" }
        assertTrue(TheFeedMessages.needsCollapse(long))
        val collapsed = TheFeedMessages.collapsedText(long)
        assertTrue(collapsed.length < long.length)
        assertTrue(collapsed.endsWith("…"))
        val manyLines = (1..10).joinToString("\n") { "line $it" }
        assertTrue(TheFeedMessages.needsCollapse(manyLines))
        assertTrue(TheFeedMessages.collapsedText(manyLines).count { it == '\n' } < 10)
    }

    @Test
    fun albumFolding() {
        val display = TheFeedMessages.toDisplay(listOf(
            TfMessage(1, 1000, "[IMAGE]10:1,0:10001:1:00000001:a.jpg\nalbum caption"),
            TfMessage(2, 1001, "[IMAGE]10:1,0:10002:1:00000002:b.jpg"),
            TfMessage(3, 1002, "[IMAGE]10:1,0:10003:1:00000003:c.jpg"),
            TfMessage(4, 2000, "separate")
        ))
        assertEquals(2, display.size)
        assertEquals(3, display[0].allMedia.size)
        assertEquals("album caption", display[0].text)
        assertEquals("separate", display[1].text)
    }

    @Test
    fun formatting() {
        assertEquals("عکس", TheFeedMessages.mediaLabel("[IMAGE]"))
        assertEquals("512 B", TheFeedMessages.formatSize(512))
        assertEquals("2 KB", TheFeedMessages.formatSize(2048))
        assertEquals("کانال", TheFeedMessages.channelTypeLabel(0))
        assertEquals("X", TheFeedMessages.channelTypeLabel(2))
    }
}
