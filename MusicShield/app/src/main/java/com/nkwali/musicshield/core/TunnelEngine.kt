package com.nkwali.musicshield.core

import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * Reads IPv4 packets from the tunnel, filters DNS and TLS SNI, and relays the rest.
 * Pure JVM code: Android specifics (protect, TUN I/O) are passed in.
 */
class TunnelEngine(
    private val output: (ByteArray) -> Unit,
    private val hostFilter: (String) -> Boolean,
    private val blockListener: (kind: String, host: String) -> Unit,
    private val virtualDns: InetAddress,
    private val upstreamDns: () -> InetAddress,
    val mtu: Int = 1500,
    private val protectSocket: (Socket) -> Unit = {},
    private val protectDatagram: (DatagramSocket) -> Unit = {},
) {
    internal val pool = Executors.newCachedThreadPool()
    private val timer = Executors.newSingleThreadScheduledExecutor()
    private val flows = ConcurrentHashMap<FlowKey, TcpFlow>()
    private val udpSessions = ConcurrentHashMap<FlowKey, DatagramSocket>()
    private val virtualDnsInt = u32(virtualDns.address, 0)
    @Volatile private var running = true

    init {
        timer.scheduleWithFixedDelay({
            val now = System.currentTimeMillis()
            for (f in flows.values) {
                runCatching {
                    if (now - f.lastActivity > IDLE_MS) f.abort() else f.tick(now)
                }
            }
        }, 100, 100, TimeUnit.MILLISECONDS)
    }

    internal fun write(packet: ByteArray) {
        if (!running) return
        try {
            synchronized(output) { output(packet) }
        } catch (_: Exception) {
            // The tunnel is closing, or its queue is full; TCP will retransmit.
        }
    }

    internal fun shouldBlock(host: String) = hostFilter(host)
    internal fun onBlocked(kind: String, host: String) = blockListener(kind, host)
    internal fun protect(s: Socket) = protectSocket(s)
    internal fun remove(flow: TcpFlow) { flows.remove(flow.key, flow) }
    internal fun remoteAddress(dst: Int): InetAddress =
        if (dst == virtualDnsInt) upstreamDns() else address(dst)

    private fun address(a: Int): InetAddress =
        InetAddress.getByAddress(ByteArray(4).also { put32(it, 0, a) })

    /** Call from a single reader thread. The buffer may be reused afterwards. */
    fun handlePacket(buf: ByteArray, len: Int) {
        if (!running) return
        val ip = Ip4.parse(buf, len) ?: return
        when (ip.protocol) {
            PROTO_TCP -> handleTcp(buf, ip)
            PROTO_UDP -> handleUdp(buf, ip)
        }
    }

    private fun handleTcp(b: ByteArray, ip: Ip4) {
        val t = ip.headerLen
        if (ip.totalLen < t + 20) return
        val srcPort = u16(b, t)
        val dstPort = u16(b, t + 2)
        val seq = u32(b, t + 4)
        val ack = u32(b, t + 8)
        val dataOff = ((b[t + 12].toInt() and 0xF0) ushr 4) * 4
        val flags = b[t + 13].toInt() and 0xFF
        val window = u16(b, t + 14)
        if (dataOff < 20 || t + dataOff > ip.totalLen) return
        val data = b.copyOfRange(t + dataOff, ip.totalLen)
        val key = FlowKey(srcPort, ip.dst, dstPort)
        val existing = flows[key]

        if (flags and SYN != 0 && flags and ACK == 0 && existing == null) {
            // On the virtual resolver only plain DNS is served; refusing 853 stops DoT.
            if ((ip.dst == virtualDnsInt && dstPort != 53) || flows.size >= MAX_FLOWS) {
                write(PacketBuilder.tcp(ip.dst, dstPort, ip.src, srcPort, 0, seq + 1, RST or ACK, 0))
                return
            }
            val flow = TcpFlow(this, key, ip.src, seq, mssOption(b, t + 20, t + dataOff), window)
            flows[key] = flow
            flow.accept()
        } else if (existing != null) {
            existing.onSegment(seq, ack, flags, window, data)
        } else if (flags and RST == 0) {
            val end = seq + data.size + (if (flags and FIN != 0) 1 else 0)
            write(PacketBuilder.tcp(ip.dst, dstPort, ip.src, srcPort, ack, end, RST or ACK, 0))
        }
    }

    private fun mssOption(b: ByteArray, from: Int, to: Int): Int {
        var i = from
        while (i < to) {
            val kind = b[i].toInt()
            if (kind == 0) break
            if (kind == 1) { i++; continue }
            if (i + 1 >= to) break
            val len = b[i + 1].toInt() and 0xFF
            if (len < 2 || i + len > to) break
            if (kind == 2 && len == 4) return u16(b, i + 2).coerceIn(536, mtu - 40)
            i += len
        }
        return 536
    }

    private fun handleUdp(b: ByteArray, ip: Ip4) {
        val t = ip.headerLen
        if (ip.totalLen < t + 8) return
        val srcPort = u16(b, t)
        val dstPort = u16(b, t + 2)
        val payload = b.copyOfRange(t + 8, ip.totalLen)
        when {
            dstPort == 53 -> handleDns(ip, srcPort, payload)
            ip.dst ushr 28 == 0xE || ip.dst == -1 -> Unit            // multicast / broadcast
            else -> relayUdp(ip, srcPort, dstPort, payload)
        }
    }

    private fun handleDns(ip: Ip4, srcPort: Int, query: ByteArray) {
        fun reply(answer: ByteArray, n: Int = answer.size) =
            write(PacketBuilder.udp(ip.dst, 53, ip.src, srcPort, answer, n))

        val q = Dns.parseQuestion(query) ?: return
        if (shouldBlock(q.name)) {
            onBlocked("DNS", q.name)
            reply(Dns.blockedResponse(query, q))
            return
        }
        runCatching {
            pool.execute {
                try {
                    DatagramSocket().use { s ->
                        protectDatagram(s)
                        s.soTimeout = 5000
                        s.connect(InetSocketAddress(upstreamDns(), 53))
                        s.send(DatagramPacket(query, query.size))
                        val answer = DatagramPacket(ByteArray(4096), 4096)
                        s.receive(answer)
                        // Larger answers than the MTU are dropped; clients retry over TCP.
                        if (answer.length <= mtu - 28) reply(answer.data, answer.length)
                    }
                } catch (_: IOException) {
                    // The client retries on its own.
                }
            }
        }
    }

    private fun relayUdp(ip: Ip4, srcPort: Int, dstPort: Int, payload: ByteArray) {
        val key = FlowKey(srcPort, ip.dst, dstPort)
        try {
            val socket = udpSessions[key] ?: run {
                if (udpSessions.size >= MAX_UDP) return
                val s = DatagramSocket()
                protectDatagram(s)
                s.soTimeout = 60_000
                s.connect(InetSocketAddress(address(ip.dst), dstPort))
                udpSessions[key] = s
                pool.execute {
                    val packet = DatagramPacket(ByteArray(65535), 65535)
                    try {
                        while (running) {
                            s.receive(packet)
                            if (packet.length <= mtu - 28) {
                                write(PacketBuilder.udp(ip.dst, dstPort, ip.src, srcPort, packet.data, packet.length))
                            }
                        }
                    } catch (_: SocketTimeoutException) {
                    } catch (_: IOException) {
                    } finally {
                        udpSessions.remove(key, s)
                        s.close()
                    }
                }
                s
            }
            socket.send(DatagramPacket(payload, payload.size))
        } catch (_: IOException) {
            udpSessions.remove(key)?.close()
        }
    }

    fun stop() {
        running = false
        timer.shutdownNow()
        flows.values.toList().forEach { it.close() }
        udpSessions.values.toList().forEach { it.close() }
        pool.shutdownNow()
    }

    private companion object {
        const val MAX_FLOWS = 256
        const val MAX_UDP = 64
        const val IDLE_MS = 10 * 60 * 1000L
    }
}
