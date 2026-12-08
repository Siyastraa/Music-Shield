package com.nkwali.musicshield.core

/**
 * Compatibility-mode policy. Music Shield does not block advertising,
 * measurement, authentication, playback, or content-delivery hosts.
 */
object BlockRules {
    fun build(youtube: Boolean, spotifyOn: Boolean): Set<String> = emptySet()
    fun isBlocked(host: String, rules: Set<String>): Boolean = false
}
