package com.nkwali.musicshield.core

import java.io.ByteArrayOutputStream

/** Extracts the server name from a TLS ClientHello, which may span segments and records. */
object Sni {
    sealed interface Result {
        data class Found(val host: String) : Result
        data object NeedMore : Result
        data object None : Result      // not TLS, or no SNI (e.g. hidden by ECH)
    }

    fun parse(data: ByteArray): Result {
        val hs = ByteArrayOutputStream()
        var i = 0
        while (true) {
            if (i < data.size && data[i].toInt() != 0x16) return Result.None
            if (i + 5 > data.size) return Result.NeedMore
            val len = u16(data, i + 3)
            if (len == 0 || len > 18432) return Result.None
            val available = minOf(len, data.size - i - 5)
            hs.write(data, i + 5, available)
            val h = hs.toByteArray()
            if (h.size >= 4) {
                if (h[0].toInt() != 1) return Result.None          // not a ClientHello
                val total = 4 + (((h[1].toInt() and 0xFF) shl 16) or u16(h, 2))
                if (total > 65536) return Result.None
                if (h.size >= total) return parseHello(h, total)
            }
            if (available < len) return Result.NeedMore
            i += 5 + len
        }
    }

    private fun parseHello(h: ByteArray, end: Int): Result = try {
        var p = 4 + 2 + 32                                    // header, version, random
        p += 1 + (h[p].toInt() and 0xFF)                      // session id
        p += 2 + u16(h, p)                                    // cipher suites
        p += 1 + (h[p].toInt() and 0xFF)                      // compression
        val extEnd = minOf(end, p + 2 + u16(h, p))
        p += 2
        var result: Result = Result.None
        while (p + 4 <= extEnd) {
            val type = u16(h, p)
            val len = u16(h, p + 2)
            p += 4
            if (type == 0) {
                // server_name: list length(2), name type(1), name length(2), name
                val n = u16(h, p + 3)
                if (h[p + 2].toInt() == 0 && p + 5 + n <= extEnd) {
                    result = Result.Found(String(h, p + 5, n, Charsets.US_ASCII).lowercase())
                }
                break
            }
            p += len
        }
        result
    } catch (e: IndexOutOfBoundsException) {
        Result.None
    }
}
