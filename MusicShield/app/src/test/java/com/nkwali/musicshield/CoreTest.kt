package com.nkwali.musicshield

import com.nkwali.musicshield.core.BlockRules
import com.nkwali.musicshield.core.Sni
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class CoreTest {
    @Test fun compatibilityModeDoesNotBlockMusicOrAdHosts() {
        val rules = BlockRules.build(youtube = true, spotifyOn = true)
        listOf("pubads.g.doubleclick.net", "googlevideo.com", "youtubei.googleapis.com",
            "spclient.wg.spotify.com", "i.scdn.co")
            .forEach { assertFalse(it, BlockRules.isBlocked(it, rules)) }
    }

    @Test fun notTlsHasNoSni() {
        assertEquals(Sni.Result.None, Sni.parse("GET / HTTP/1.1".toByteArray()))
    }
}
