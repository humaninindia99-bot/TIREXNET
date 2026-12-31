package com.tirexnet.app.thefeed

import android.content.Context
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.util.Collections

/**
 * Profile management: defaults disabled until enabled, per-profile
 * enable/disable, permanent deletion (tombstone), install-enables,
 * resolver grouping by config name, and scan-first resolver use.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class TheFeedProfileManagementTest {

    private val ctx: Context get() = RuntimeEnvironment.getApplication()

    @Before
    fun clearPrefs() {
        ctx.getSharedPreferences("tirexnet", Context.MODE_PRIVATE).edit().clear().commit()
    }

    private fun cfg(domain: String, nickname: String, key: String = "k-$domain",
                    resolvers: List<String> = emptyList()) =
        TheFeedConfig(scheme = "thefeed", domain = domain, key = key,
            nickname = nickname, resolvers = resolvers)

    // ------------------------------------------------------------ catalog

    @Test
    fun defaultsAreDisabledUntilEnabled() {
        val defaults = listOf(cfg("a.example.com", "A"), cfg("b.example.com", "B"))
        val profiles = TheFeedProfileCatalog.build(
            installed = emptyList(), defaults = defaults,
            enabledIds = emptySet(), deletedIds = emptySet(), primaryId = null
        )
        assertEquals(2, profiles.size)
        assertTrue(profiles.none { it.enabled })
        assertTrue(TheFeedProfileCatalog.enabled(profiles).isEmpty())

        val oneEnabled = TheFeedProfileCatalog.build(
            installed = emptyList(), defaults = defaults,
            enabledIds = setOf(TheFeedProfileCatalog.idOf(defaults[1])),
            deletedIds = emptySet(), primaryId = null
        )
        assertEquals(listOf("B"),
            TheFeedProfileCatalog.enabled(oneEnabled).map { it.config.nickname })
    }

    @Test
    fun deletedProfilesStayDeletedAndInstalledWinsOverSameDefault() {
        val mine = cfg("a.example.com", "Mine", key = "same")
        val sameDefault = cfg("a.example.com", "Default A", key = "same")
        val otherDefault = cfg("b.example.com", "B")
        val profiles = TheFeedProfileCatalog.build(
            installed = listOf(mine), defaults = listOf(sameDefault, otherDefault),
            enabledIds = setOf(TheFeedProfileCatalog.idOf(mine)),
            deletedIds = setOf(TheFeedProfileCatalog.idOf(otherDefault)),
            primaryId = TheFeedProfileCatalog.idOf(mine)
        )
        // Same-server default is not duplicated; deleted default is gone.
        assertEquals(1, profiles.size)
        assertEquals("Mine", profiles[0].config.nickname)
        assertFalse(profiles[0].isDefault)
        assertTrue(profiles[0].enabled)
        assertTrue(profiles[0].isPrimary)
    }

    @Test
    fun resolverGroupsAreNamedByConfig() {
        val withOwn = cfg("a.example.com", "Alpha", resolvers = listOf("1.1.1.1", "8.8.8.8:53"))
        val withBank = cfg("b.example.com", "Beta")
        val profiles = TheFeedProfileCatalog.build(
            installed = listOf(withOwn), defaults = listOf(withBank),
            enabledIds = setOf(TheFeedProfileCatalog.idOf(withOwn)),
            deletedIds = emptySet(), primaryId = null
        )
        val groups = TheFeedResolverGroups.build(profiles, listOf("9.9.9.9"))
        assertEquals(listOf("Alpha", "Beta"), groups.map { it.title })
        assertTrue(groups[0].fromConfig)
        assertEquals(listOf("1.1.1.1:53", "8.8.8.8:53"), groups[0].resolvers)
        assertFalse(groups[1].fromConfig)
        assertEquals(listOf("9.9.9.9:53"), groups[1].resolvers)
        assertFalse(groups[1].profile.enabled)
    }

    @Test
    fun displayOrderPutsHealthyFirstThenUntestedThenDead() {
        val scan = TfPersistedScan(
            healthy = listOf("2.2.2.2:53"), probed = listOf("2.2.2.2:53", "1.1.1.1:53"),
            total = 3, atMs = 1L
        )
        val sorted = TheFeedResolverGroups.sortedForDisplay(
            listOf("1.1.1.1:53", "3.3.3.3:53", "2.2.2.2:53"), scan) { 0.0 }
        assertEquals(listOf("2.2.2.2:53", "3.3.3.3:53", "1.1.1.1:53"), sorted)
    }

    // ------------------------------------------------------------ store

    @Test
    fun freshInstallDefaultsAllDisabled() {
        val profiles = TheFeedStore.profiles(ctx)
        assertEquals(5, profiles.size)
        assertTrue(profiles.all { it.isDefault })
        assertTrue(profiles.none { it.enabled })
        assertTrue(TheFeedStore.enabledProfiles(ctx).isEmpty())
        assertEquals(null, TheFeedStore.activeConfig(ctx))
    }

    @Test
    fun legacyActiveConfigMigratesEnabledDefaultsStayDisabled() {
        // Simulate a pre-management user: only the old active config key.
        ctx.getSharedPreferences("tirexnet", Context.MODE_PRIVATE).edit()
            .putString("thefeed_active_config",
                "thefeed://mine.example.com/secret?n=Mine&r=1.1.1.1")
            .commit()
        val profiles = TheFeedStore.profiles(ctx)
        val mine = profiles.first { it.config.nickname == "Mine" }
        assertFalse(mine.isDefault)
        assertTrue(mine.enabled)
        assertTrue(mine.isPrimary)
        assertTrue(profiles.filter { it.isDefault }.none { it.enabled })
        assertEquals(listOf("Mine"),
            TheFeedStore.enabledProfiles(ctx).map { it.config.nickname })
    }

    @Test
    fun enableDisableAndDeletePersist() {
        val defaults = TheFeedStore.profiles(ctx)
        val first = defaults[0]
        val second = defaults[1]

        TheFeedStore.setProfileEnabled(ctx, first.id, true)
        var after = TheFeedStore.profiles(ctx)
        assertTrue(after.first { it.id == first.id }.enabled)
        assertTrue(after.first { it.id == first.id }.isPrimary)
        assertFalse(after.first { it.id == second.id }.enabled)

        TheFeedStore.setProfileEnabled(ctx, first.id, false)
        after = TheFeedStore.profiles(ctx)
        assertFalse(after.first { it.id == first.id }.enabled)
        assertEquals(null, TheFeedStore.activeConfig(ctx))

        // Deleting a default is permanent (tombstone), across re-reads.
        TheFeedStore.deleteProfile(ctx, second.id)
        after = TheFeedStore.profiles(ctx)
        assertEquals(4, after.size)
        assertTrue(after.none { it.id == second.id })
        assertEquals(4, TheFeedStore.profiles(ctx).size)
    }

    @Test
    fun installEnablesAndDeleteThenReinstallRevives() {
        val raw = "thefeed://feed.example.com/secret?n=MyFeed&r=1.1.1.1,8.8.8.8"
        val installed = TheFeedStore.installConfig(ctx, raw)
        assertNotNull(installed)
        var profiles = TheFeedStore.profiles(ctx)
        val mine = profiles.first { it.config.nickname == "MyFeed" }
        assertFalse(mine.isDefault)
        assertTrue(mine.enabled)
        assertTrue(mine.isPrimary)
        assertEquals("feed.example.com", TheFeedStore.activeConfig(ctx)?.domain)

        TheFeedStore.deleteProfile(ctx, mine.id)
        profiles = TheFeedStore.profiles(ctx)
        assertTrue(profiles.none { it.config.nickname == "MyFeed" })
        assertEquals(null, TheFeedStore.activeConfig(ctx))

        // Explicit re-install is the only way back, and it re-enables.
        TheFeedStore.installConfig(ctx, raw)
        profiles = TheFeedStore.profiles(ctx)
        assertTrue(profiles.first { it.config.nickname == "MyFeed" }.enabled)
    }

    @Test
    fun disablingPrimaryPromotesNextEnabled() {
        TheFeedStore.installConfig(ctx, "thefeed://one.example.com/k1?n=One&r=1.1.1.1")
        TheFeedStore.installConfig(ctx, "thefeed://two.example.com/k2?n=Two&r=8.8.8.8")
        var profiles = TheFeedStore.profiles(ctx)
        val two = profiles.first { it.config.nickname == "Two" }
        assertTrue(two.isPrimary)

        TheFeedStore.setProfileEnabled(ctx, two.id, false)
        profiles = TheFeedStore.profiles(ctx)
        assertTrue(profiles.first { it.config.nickname == "One" }.isPrimary)
        assertEquals("one.example.com", TheFeedStore.activeConfig(ctx)?.domain)
        assertEquals(listOf("One"),
            TheFeedStore.enabledProfiles(ctx).map { it.config.nickname })
    }

    @Test
    fun scanResultPersistsPerProfileAndDiesWithProfile() {
        val profile = TheFeedStore.profiles(ctx)[0]
        TheFeedStore.setScanResult(ctx, profile.id, TfPersistedScan(
            healthy = listOf("1.1.1.1:53"), probed = listOf("1.1.1.1:53", "8.8.8.8:53"),
            total = 200, atMs = 42L
        ))
        val read = TheFeedStore.scanResult(ctx, profile.id)
        assertNotNull(read)
        assertEquals(1, read!!.healthyCount)
        assertEquals(2, read.probedCount)
        assertEquals(200, read.total)

        TheFeedStore.deleteProfile(ctx, profile.id)
        assertEquals(null, TheFeedStore.scanResult(ctx, profile.id))
    }

    // ------------------------------------------------------------ scan-first

    @Test
    fun scanPolicyIsLightAndBounded() {
        assertTrue(TfResolverScanPolicy.MAX_CONCURRENCY <= 4)
        assertTrue(TfResolverScanPolicy.TIMEOUT_MS <= 2500)
        assertTrue(TfResolverScanPolicy.MAX_PROBED in 1..128)
        assertEquals(TfResolverScanPolicy.TIMEOUT_MS,
            TfResolverScanPolicy.timeoutMs(60000))
        // Stops at target healthy, at the cap, and at the end of the list.
        assertFalse(TfResolverScanPolicy.shouldContinue(
            TfResolverScanPolicy.BATCH_SIZE, TfResolverScanPolicy.TARGET_HEALTHY, 200, false))
        assertFalse(TfResolverScanPolicy.shouldContinue(
            TfResolverScanPolicy.MAX_PROBED, 0, 200, false))
        assertTrue(TfResolverScanPolicy.shouldContinue(12, 0, 200, false))
        assertTrue(TfResolverScanPolicy.shouldContinue(150, 0, 200, true))
        assertFalse(TfResolverScanPolicy.shouldContinue(200, 0, 200, true))
    }

    @Test
    fun scanOrderPrefersPreviouslyConnected() {
        val stats = mapOf(
            "1.1.1.1:53" to TfResolverStat(success = 0, failure = 5),
            "8.8.8.8:53" to TfResolverStat(success = 10, failure = 0, totalMs = 1000)
        )
        val ordered = TfResolverScanPolicy.order(
            listOf("1.1.1.1:53", "9.9.9.9:53", "8.8.8.8:53"), stats)
        assertEquals(listOf("8.8.8.8:53", "9.9.9.9:53", "1.1.1.1:53"), ordered)
    }

    @Test
    fun firstReadScansFirstAndOnlyHealthyResolversAreUsed() {
        val calls = Collections.synchronizedList(ArrayList<String>())
        val config = cfg("f.example.com", "F",
            resolvers = listOf("1.1.1.1", "8.8.8.8", "9.9.9.9"))
        val client = TheFeedDnsClient(
            config, config.resolvers, TfClientSettings(timeoutMs = 1000),
            transportOverride = { resolver, _ ->
                calls.add(resolver)
                if (resolver.startsWith("8.8.8.8")) byteArrayOf(7)
                else throw TfDnsException("dead resolver")
            }
        )
        assertEquals(0, client.activeCount())
        val block = client.fetchBlock(0, 0, maxAttempts = 1)
        assertTrue(block.contentEquals(byteArrayOf(7)))
        assertTrue(client.hasScanned())
        assertEquals(listOf("8.8.8.8:53"), client.healthyResolvers())
        // Dead resolvers were touched by the scan only, never for the read.
        assertEquals(1, calls.count { it.startsWith("1.1.1.1") })
        assertEquals(1, calls.count { it.startsWith("9.9.9.9") })
        assertTrue(calls.count { it.startsWith("8.8.8.8") } >= 2)
        val scan = client.lastScanResult()
        assertNotNull(scan)
        assertEquals(1, scan!!.healthyCount)
        assertEquals(3, scan.probedCount)
        client.close()
    }

    @Test
    fun noHealthyResolverAfterScanFailsClosed() {
        val config = cfg("f.example.com", "F", resolvers = listOf("1.1.1.1", "8.8.8.8"))
        val client = TheFeedDnsClient(
            config, config.resolvers, TfClientSettings(timeoutMs = 500),
            transportOverride = { _, _ -> throw TfDnsException("dead resolver") }
        )
        try {
            client.fetchBlock(0, 0, maxAttempts = 1)
            fail("must not read through unscanned/dead resolvers")
        } catch (e: TfDnsException) {
            assertTrue(e.message!!.contains("no healthy resolvers"))
        }
        assertEquals(0, client.activeCount())
        client.close()
    }

    @Test
    fun automaticScanStopsEarlyFullScanProbesAll() {
        val many = (1..200).map { "10.0.0.$it" }
        val config = cfg("f.example.com", "F", resolvers = many)
        val client = TheFeedDnsClient(
            config, config.resolvers, TfClientSettings(timeoutMs = 500),
            transportOverride = { _, _ -> byteArrayOf(1) }
        )
        val light = client.scanResolvers()
        assertTrue(light.size <= TfResolverScanPolicy.BATCH_SIZE)
        assertTrue(light.all { it.healthy == true })
        assertEquals(light.size, client.activeCount())

        val full = client.probeAll(timeoutMs = 500)
        assertEquals(200, full.size)
        assertEquals(200, client.activeCount())
        client.close()
    }
}
