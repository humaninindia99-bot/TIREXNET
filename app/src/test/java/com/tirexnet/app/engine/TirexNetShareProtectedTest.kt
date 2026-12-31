package com.tirexnet.app.engine

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Protected share: only when the sender enables it is the recipient's copy
 * locked (no view/edit/copy/re-share). Normal share and own imports stay
 * fully editable.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class TirexNetShareProtectedTest {

    private val raw = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=tcp&security=none#Home"

    private fun share(protectedShare: Boolean): String = TirexNetShare.encode(
        name = "Home",
        engine = ConfigEngine.XRAY,
        raw = raw,
        origin = TirexNetShare.ProfileOrigin.MANUAL,
        protectedProfile = protectedShare,
    ).uri

    @Test fun protectedShareOn_recipientCopyIsLocked() {
        val payload = TirexNetShare.decode(share(protectedShare = true)).payload
        assertTrue(payload.protectedProfile)
        assertEquals(raw, payload.raw)
        // Recipient copy (PROTECTED_IMPORT) cannot be re-shared.
        assertFalse(TirexNetShare.canShare(
            TirexNetShare.ProfileOrigin.PROTECTED_IMPORT, isLocal = true, panelId = ""))
    }

    @Test fun protectedShareOff_recipientCanEditAndReshare() {
        val payload = TirexNetShare.decode(share(protectedShare = false)).payload
        assertFalse(payload.protectedProfile)
        assertTrue(TirexNetShare.canShare(
            TirexNetShare.ProfileOrigin.IMPORTED_TIREXNET, isLocal = true, panelId = ""))
    }

    @Test fun ownImportOrigins_stayShareableAndEditable() {
        for (origin in listOf(
            TirexNetShare.ProfileOrigin.PASTED,
            TirexNetShare.ProfileOrigin.MANUAL,
            TirexNetShare.ProfileOrigin.LOCAL_DUPLICATE,
            TirexNetShare.ProfileOrigin.UNKNOWN,
        )) {
            assertTrue("$origin must stay shareable",
                TirexNetShare.canShare(origin, isLocal = true, panelId = ""))
        }
    }
}
