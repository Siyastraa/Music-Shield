package com.nkwali.musicshield.core

internal fun u16(b: ByteArray, o: Int): Int =
    ((b[o].toInt() and 0xFF) shl 8) or (b[o + 1].toInt() and 0xFF)

internal fun u32(b: ByteArray, o: Int): Int = (u16(b, o) shl 16) or u16(b, o + 2)

internal fun put16(b: ByteArray, o: Int, v: Int) {
    b[o] = (v ushr 8).toByte()
    b[o + 1] = v.toByte()
}

internal fun put32(b: ByteArray, o: Int, v: Int) {
    put16(b, o, v ushr 16)
    put16(b, o + 2, v)
}

const val PROTO_ICMP = 1
const val PROTO_TCP = 6
const val PROTO_UDP = 17

const val FIN = 0x01
const val SYN = 0x02
const val RST = 0x04
const val PSH = 0x08
const val ACK = 0x10

/** A parsed IPv4 header. Addresses are kept as 32-bit ints. */
class Ip4(val protocol: Int, val src: Int, val dst: Int, val headerLen: Int, val totalLen: Int) {
    companion object {
        fun parse(b: ByteArray, len: Int): Ip4? {
            if (len < 20 || (b[0].toInt() and 0xF0) != 0x40) return null
            val ihl = (b[0].toInt() and 0x0F) * 4
            val total = u16(b, 2)
            if (ihl < 20 || total > len || total < ihl) return null
            if (u16(b, 6) and 0x3FFF != 0) return null          // fragments are not supported
            return Ip4(b[9].toInt() and 0xFF, u32(b, 12), u32(b, 16), ihl, total)
        }
    }
}

object PacketBuilder {
    private fun sum(b: ByteArray, off: Int, len: Int, initial: Long): Long {
        var s = initial
        var i = off
        while (i + 1 < off + len) { s += u16(b, i); i += 2 }
        if (i < off + len) s += (b[i].toInt() and 0xFF) shl 8
        return s
    }

    private fun fold(sum: Long): Int {
        var s = sum
        while (s ushr 16 != 0L) s = (s and 0xFFFF) + (s ushr 16)
        return s.toInt().inv() and 0xFFFF
    }

    private fun ipHeader(p: ByteArray, protocol: Int, src: Int, dst: Int) {
        p[0] = 0x45
        put16(p, 2, p.size)
        put16(p, 6, 0x4000)            // don't fragment
        p[8] = 64
        p[9] = protocol.toByte()
        put32(p, 12, src)
        put32(p, 16, dst)
        put16(p, 10, fold(sum(p, 0, 20, 0)))
    }

    private fun transportChecksum(p: ByteArray, protocol: Int): Int {
        val len = p.size - 20
        return fold(sum(p, 20, len, sum(p, 12, 8, (protocol + len).toLong())))
    }

    fun udp(src: Int, srcPort: Int, dst: Int, dstPort: Int, payload: ByteArray, len: Int = payload.size): ByteArray {
        val p = ByteArray(28 + len)
        put16(p, 20, srcPort)
        put16(p, 22, dstPort)
        put16(p, 24, 8 + len)
        payload.copyInto(p, 28, 0, len)
        ipHeader(p, PROTO_UDP, src, dst)
        val c = transportChecksum(p, PROTO_UDP)
        put16(p, 26, if (c == 0) 0xFFFF else c)
        return p
    }

    fun tcp(
        src: Int, srcPort: Int, dst: Int, dstPort: Int,
        seq: Int, ack: Int, flags: Int, window: Int,
        payload: ByteArray = ByteArray(0), offset: Int = 0, len: Int = payload.size,
        mss: Int = 0,
    ): ByteArray {
        val headerLen = if (mss > 0) 24 else 20
        val p = ByteArray(20 + headerLen + len)
        put16(p, 20, srcPort)
        put16(p, 22, dstPort)
        put32(p, 24, seq)
        put32(p, 28, ack)
        p[32] = ((headerLen / 4) shl 4).toByte()
        p[33] = flags.toByte()
        put16(p, 34, window)
        if (mss > 0) { p[40] = 2; p[41] = 4; put16(p, 42, mss) }
        payload.copyInto(p, 20 + headerLen, offset, offset + len)
        ipHeader(p, PROTO_TCP, src, dst)
        put16(p, 36, transportChecksum(p, PROTO_TCP))
        return p
    }

    /** ICMP "port unreachable": makes apps give up on QUIC at once and use TCP. */
    fun portUnreachable(original: ByteArray, ip: Ip4): ByteArray {
        val quoted = minOf(ip.totalLen, ip.headerLen + 8)
        val p = ByteArray(28 + quoted)
        p[20] = 3
        p[21] = 3
        original.copyInto(p, 28, 0, quoted)
        put16(p, 22, fold(sum(p, 20, p.size - 20, 0)))
        ipHeader(p, PROTO_ICMP, ip.dst, ip.src)
        return p
    }
}
