package com.nkwali.musicshield.core

object Dns {
    const val TYPE_A = 1
    const val TYPE_AAAA = 28

    data class Question(val name: String, val type: Int, val end: Int)

    /** Reads the first question of a DNS query. Returns null if malformed. */
    fun parseQuestion(msg: ByteArray): Question? {
        if (msg.size < 17) return null
        if (msg[2].toInt() and 0x80 != 0) return null        // a response, not a query
        if (u16(msg, 4) < 1) return null
        var i = 12
        val name = StringBuilder()
        while (true) {
            if (i >= msg.size) return null
            val len = msg[i].toInt() and 0xFF
            if (len == 0) { i++; break }
            if (len > 63 || i + 1 + len > msg.size) return null
            if (name.isNotEmpty()) name.append('.')
            name.append(String(msg, i + 1, len, Charsets.US_ASCII))
            i += 1 + len
        }
        if (i + 4 > msg.size) return null
        return Question(name.toString().lowercase(), u16(msg, i), i + 4)
    }

    /** A -> 0.0.0.0, anything else -> empty NOERROR answer. */
    fun blockedResponse(query: ByteArray, q: Question): ByteArray =
        response(query, q, if (q.type == TYPE_A) ByteArray(4) else null)

    fun emptyResponse(query: ByteArray, q: Question): ByteArray = response(query, q, null)

    private fun response(query: ByteArray, q: Question, address: ByteArray?): ByteArray {
        val answerLen = if (address != null) 12 + address.size else 0
        val out = ByteArray(q.end + answerLen)
        query.copyInto(out, 0, 0, q.end)
        out[2] = (0x80 or (query[2].toInt() and 0x01)).toByte()  // QR=1, keep RD
        out[3] = 0x80.toByte()                                    // RA=1, NOERROR
        put16(out, 4, 1)
        put16(out, 6, if (address != null) 1 else 0)
        put16(out, 8, 0)
        put16(out, 10, 0)
        if (address != null) {
            var i = q.end
            put16(out, i, 0xC00C); i += 2       // pointer to the question name
            put16(out, i, q.type); i += 2
            put16(out, i, 1); i += 2            // class IN
            put16(out, i, 0); put16(out, i + 2, 60); i += 4   // TTL 60 s
            put16(out, i, address.size); i += 2
            address.copyInto(out, i)
        }
        return out
    }
}
