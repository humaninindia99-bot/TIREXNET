package com.tirexnet.app.thefeed

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Multi-profile feed merge: the "only one channel found" fix. A profile
 * whose server carries a single announcement channel must not hide the
 * many channels of the other (built-in default) profiles.
 */
class TheFeedMergeTest {

    private fun cfg(domain: String, nickname: String, key: String = "k-$domain") =
        TheFeedConfig(scheme = "thefeed", domain = domain, key = key, nickname = nickname)

    private fun meta(vararg names: String) = TfMetadata(
        nextFetch = 0, telegramLoggedIn = false, chatAvailable = false,
        mtprotoAvailable = false,
        channels = names.mapIndexed { i, name ->
            TfChannelInfo(
                index = i + 1, name = name, displayName = name, blocks = 1,
                lastMsgId = 10L + i, contentHash = 0, chatType = 0, canSend = false
            )
        },
        extended = true, blockCount = 1
    )

    @Test
    fun singleChannelProfileDoesNotHideOtherProfiles() {
        val active = cfg("tlg.example.space", "telegram proxy")
        val news = cfg("nws.example.site", "news")
        val vpn = cfg("cfg.example.site", "vpn")
        val feeds = listOf(
            TfProfileFeed(active, isActive = true, metadata = meta("networkti")),
            TfProfileFeed(news, isActive = false,
                metadata = meta("networkti", "VahidOnline", "IranintlTV")),
            TfProfileFeed(vpn, isActive = false,
                metadata = meta("networkti", "thefeedconfig", "whitedns"))
        )
        val merged = TheFeedMerge.merge(feeds)
        // 1 + 3 + 3 read, duplicates removed -> 5 unique channels.
        assertEquals(7, TheFeedMerge.totalChannels(feeds))
        assertEquals(
            listOf("networkti", "VahidOnline", "IranintlTV", "thefeedconfig", "whitedns"),
            merged.map { it.info.name }
        )
        // Duplicate opens through the first (active) profile carrying it;
        // every other channel keeps its own origin config.
        assertEquals("tlg.example.space", merged[0].config.domain)
        assertTrue(merged[0].isActive)
        assertEquals("nws.example.site", merged[1].config.domain)
        assertEquals("cfg.example.site", merged[3].config.domain)
        assertEquals("news • nws.example.site", merged[1].originLabel)
    }

    @Test
    fun failedProfileKeepsOthersAndItsOwnError() {
        val feeds = listOf(
            TfProfileFeed(cfg("a.example.com", "A"), isActive = true,
                metadata = null, error = "timeout"),
            TfProfileFeed(cfg("b.example.com", "B"), isActive = false,
                metadata = meta("one", "two")),
            TfProfileFeed(cfg("c.example.com", "C"), isActive = false,
                metadata = meta("three"), error = "stale cache")
        )
        val merged = TheFeedMerge.merge(feeds)
        assertEquals(listOf("one", "two", "three"), merged.map { it.info.name })
        assertEquals(3, TheFeedMerge.totalChannels(feeds))
        assertEquals("timeout", feeds[0].error)
        assertEquals(0, feeds[0].channelCount)
    }

    @Test
    fun profilesKeepActiveFirstAndDropSameServerDefault() {
        val active = cfg("nws.example.site", "my news", key = "same")
        val defaults = listOf(
            cfg("nws.example.site", "news", key = "same"),
            cfg("cfg.example.site", "vpn"),
            cfg("cfg.example.site", "vpn again")
        )
        val profiles = TheFeedMerge.profiles(active, defaults)
        assertEquals(2, profiles.size)
        assertEquals("my news", profiles[0].first.nickname)
        assertTrue(profiles[0].second)
        assertEquals("cfg.example.site", profiles[1].first.domain)
        // No active config: defaults alone still form the feed.
        assertEquals(2, TheFeedMerge.profiles(null, defaults).size)
    }

    @Test
    fun builtInDefaultProfilesAreComplete() {
        val defaults = TheFeedDefaultProfiles.configs()
        assertEquals(5, defaults.size)
        assertTrue(defaults.all { it.domain.contains('.') && it.key.isNotBlank() })
        assertTrue(defaults.all { it.serverKeyState == "ok" })
        assertTrue(defaults.all { it.resolvers == TheFeedDefaultProfiles.RESOLVERS })
        assertTrue(TheFeedDefaultProfiles.RESOLVERS.size > 100)
        assertEquals(5, defaults.map { it.domain }.distinct().size)
    }
}
