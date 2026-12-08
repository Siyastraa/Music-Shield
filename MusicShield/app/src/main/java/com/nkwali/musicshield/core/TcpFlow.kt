package com.nkwali.musicshield.core

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

internal data class FlowKey(val srcPort: Int, val dst: Int, val dstPort: Int)

/**
 * Terminates one TCP connection coming out of the TUN device and relays it over a
 * normal socket. The TUN link is local, so this is a small TCP: no window scaling,
 * no reordering buffer, and go-back-N retransmission.
 */
internal class TcpFlow(
    private val engine: TunnelEngine,
    val key: FlowKey,
    private val clientAddr: Int,
    clientIsn: Int,
    private val clientMss: Int,
    initialWindow: Int,
) {
    private val lock = Object()
    private val isn = (System.nanoTime().toInt())
    private var rcvNxt = clientIsn + 1
    private var sndUna = isn
    private var sndNxt = isn + 1
    private var clientWindow = initialWindow

    private val unacked = ByteArrayOutputStream()   // bytes sent from sndUna, not yet acked
    private var serverFinSeq: Int? = null
    private var clientFin = false
    @Volatile private var closed = false
    private var lastProgress = System.currentTimeMillis()
    @Volatile var lastActivity = System.currentTimeMillis()
        private set
    private var dupAcks = 0
    private var recoverUntil: Int? = null          // set while repairing a loss

    private val socket = Socket()
    private val upstream = LinkedBlockingQueue<ByteArray>()
    private var queued = 0
    private var hello: ByteArrayOutputStream? =
        if (key.dstPort == 443) ByteArrayOutputStream() else null
    private var started = false

    private fun window() = (WINDOW - queued - (hello?.size() ?: 0)).coerceIn(0, WINDOW)

    private fun emit(flags: Int, seq: Int, data: ByteArray = EMPTY, off: Int = 0, len: Int = data.size, mss: Int = 0) {
        engine.write(
            PacketBuilder.tcp(
                key.dst, key.dstPort, clientAddr, key.srcPort,
                seq, rcvNxt, flags, window(), data, off, len, mss,
            )
        )
    }

    fun accept() = synchronized(lock) {
        emit(SYN or ACK, isn, mss = engine.mtu - 40)
        // Only TLS on 443 waits for the first bytes; other protocols may be server-first.
        if (hello == null) start()
    }

    fun onSegment(seq: Int, ack: Int, flags: Int, window: Int, data: ByteArray) {
        synchronized(lock) {
            if (closed) return
            lastActivity = System.currentTimeMillis()
            if (flags and RST != 0) { close(); return }
            if (flags and SYN != 0) {                    // our SYN-ACK was lost
                if (sndUna == isn) emit(SYN or ACK, isn, mss = engine.mtu - 40)
                return
            }
            if (flags and ACK != 0) onAck(ack, window, data.isEmpty() && flags and FIN == 0)
            if (closed) return

            if (data.isNotEmpty() || flags and FIN != 0) {
                if (seq != rcvNxt || clientFin || data.size > window()) {
                    emit(ACK, sndNxt)                    // ask for what we expect
                    return
                }
                if (data.isNotEmpty()) {
                    rcvNxt += data.size
                    if (!onClientData(data)) return
                }
                if (flags and FIN != 0) {
                    rcvNxt += 1
                    clientFin = true
                    if (hello != null) releaseHello()
                    upstream.put(EMPTY)                  // end-of-stream marker
                }
                emit(ACK, sndNxt)
            }
            // Zero-window probes and keep-alives carry an old sequence number and expect an ACK.
            else if (seq != rcvNxt) emit(ACK, sndNxt)
            maybeFinish()
        }
    }

    private fun onAck(ack: Int, window: Int, pure: Boolean) {
        val advanced = ack - sndUna
        if (advanced > 0 && ack - sndNxt <= 0) {
            var dataAcked = advanced
            if (sndUna == isn) dataAcked -= 1                     // SYN
            val fin = serverFinSeq
            if (fin != null && ack - fin > 0) dataAcked -= 1      // FIN
            if (dataAcked > 0) {
                val all = unacked.toByteArray()
                unacked.reset()
                if (dataAcked < all.size) unacked.write(all, dataAcked, all.size - dataAcked)
            }
            sndUna = ack
            dupAcks = 0
            lastProgress = System.currentTimeMillis()
            // A partial ACK means the next segment was lost too: resend it at once.
            val recover = recoverUntil
            if (recover != null) {
                if (ack - recover >= 0) recoverUntil = null else retransmit()
            }
        } else if (advanced == 0 && pure && sndNxt != sndUna && window == clientWindow) {
            if (++dupAcks == 3) retransmit()
        }
        clientWindow = window
        lock.notifyAll()
    }

    /** Returns false if the connection was blocked. */
    private fun onClientData(data: ByteArray): Boolean {
        val buffer = hello
        if (buffer == null) {
            queued += data.size
            upstream.put(data)
            return true
        }
        buffer.write(data)
        when (val r = Sni.parse(buffer.toByteArray())) {
            is Sni.Result.Found -> if (engine.shouldBlock(r.host)) {
                engine.onBlocked("SNI", r.host)
                emit(RST or ACK, sndNxt)
                close()
                return false
            } else releaseHello()
            Sni.Result.None -> releaseHello()
            Sni.Result.NeedMore -> if (buffer.size() > 32 * 1024) releaseHello()
        }
        return true
    }

    private fun releaseHello() {
        val bytes = hello?.toByteArray() ?: return
        hello = null
        if (bytes.isNotEmpty()) {
            queued += bytes.size
            upstream.put(bytes)
        }
        start()
    }

    private fun start() {
        if (started) return
        started = true
        engine.pool.execute(::runUpstream)
    }

    private fun runUpstream() {
        try {
            socket.bind(InetSocketAddress(0))       // creates the fd that protect() needs
            engine.protect(socket)
            socket.tcpNoDelay = true
            socket.connect(InetSocketAddress(engine.remoteAddress(key.dst), key.dstPort), 10_000)
            engine.pool.execute(::runDownstream)
            val out = socket.getOutputStream()
            while (!closed) {
                val chunk = upstream.poll(1, TimeUnit.SECONDS) ?: continue
                if (chunk === EMPTY) {
                    socket.shutdownOutput()
                    synchronized(lock) { maybeFinish() }
                    break
                }
                out.write(chunk)
                synchronized(lock) {
                    val before = window()
                    queued -= chunk.size
                    if (before < clientMss && !closed) emit(ACK, sndNxt)   // window reopened
                }
            }
        } catch (e: IOException) {
            abort()
        } catch (e: InterruptedException) {
            abort()
        } catch (e: java.util.concurrent.RejectedExecutionException) {
            close()
        }
    }

    private fun runDownstream() {
        try {
            val input = socket.getInputStream()
            val buf = ByteArray(minOf(clientMss, engine.mtu - 40))
            while (true) {
                var room: Int
                synchronized(lock) {
                    while (!closed && clientWindow - (sndNxt - sndUna) <= 0) lock.wait(500)
                    if (closed) return
                    room = minOf(buf.size, clientWindow - (sndNxt - sndUna))
                }
                val n = input.read(buf, 0, room)
                synchronized(lock) {
                    if (closed) return
                    lastActivity = System.currentTimeMillis()
                    if (sndNxt == sndUna) lastProgress = lastActivity
                    if (n < 0) {
                        serverFinSeq = sndNxt
                        emit(FIN or ACK, sndNxt)
                        sndNxt += 1
                        return
                    }
                    unacked.write(buf, 0, n)
                    emit(PSH or ACK, sndNxt, buf, 0, n)
                    sndNxt += n
                }
            }
        } catch (e: IOException) {
            abort()
        } catch (e: InterruptedException) {
            abort()
        }
    }

    private fun retransmit() {
        if (recoverUntil == null) recoverUntil = sndNxt
        if (sndUna == isn) { emit(SYN or ACK, isn, mss = engine.mtu - 40); return }
        val data = unacked.toByteArray()
        if (data.isNotEmpty()) {
            val n = minOf(data.size, clientMss, engine.mtu - 40)
            emit(PSH or ACK, sndUna, data, 0, n)
        } else serverFinSeq?.let { if (sndNxt != sndUna) emit(FIN or ACK, it) }
        lastProgress = System.currentTimeMillis()
    }

    fun tick(now: Long) = synchronized(lock) {
        if (!closed && sndNxt != sndUna && now - lastProgress > RETRANSMIT_MS) retransmit()
    }

    private fun maybeFinish() {
        if (clientFin && serverFinSeq != null && sndUna == sndNxt) {
            // Let the upstream writer drain; it closes the socket via close().
            if (upstream.isEmpty()) close()
        }
    }

    fun abort() = synchronized(lock) {
        if (!closed) {
            emit(RST or ACK, sndNxt)
            close()
        }
    }

    fun close() {
        synchronized(lock) {
            if (closed) return
            closed = true
            lock.notifyAll()
        }
        try { socket.close() } catch (_: IOException) { }
        engine.remove(this)
    }

    companion object {
        private const val WINDOW = 65535
        private const val RETRANSMIT_MS = 300L
        private val EMPTY = ByteArray(0)
    }
}
