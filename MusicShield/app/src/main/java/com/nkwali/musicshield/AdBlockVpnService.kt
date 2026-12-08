package com.nkwali.musicshield

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import com.nkwali.musicshield.core.TunnelEngine
import java.net.Inet4Address
import java.net.InetAddress

/**
 * Local VPN that only YouTube Music and Spotify are routed into.
 * Nothing is sent to a remote VPN server.
 */
class AdBlockVpnService : VpnService() {

    private var tun: ParcelFileDescriptor? = null
    private var engine: TunnelEngine? = null
    private var reader: Thread? = null
    @Volatile private var reading = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            shutdown(VpnStatus.Stopped)
            return START_NOT_STICKY
        }
        try {
            goForeground()
        } catch (e: Exception) {
            shutdown(VpnStatus.Failed("Could not start: ${e.message}"))
            return START_NOT_STICKY
        }
        startTunnel()
        return if (tun != null) START_STICKY else START_NOT_STICKY
    }

    /** Called when the user revokes the VPN or another VPN takes over. */
    override fun onRevoke() = shutdown(VpnStatus.Stopped)

    override fun onDestroy() {
        closeTunnel()
        if (AppState.vpnStatus.value !is VpnStatus.Failed) {
            AppState.vpnStatus.value = VpnStatus.Stopped
        }
        super.onDestroy()
    }

    private fun startTunnel() {
        closeTunnel()                          // also used to apply changed switches
        AppState.vpnStatus.value = VpnStatus.Starting
        val settings = AppState.settings.value
        val wanted = listOf(MusicPackages.YOUTUBE_MUSIC, MusicPackages.SPOTIFY).filter(settings::enabled)

        try {
            val builder = Builder()
                .setSession("Music Shield")
                .setMtu(MTU)
                .addAddress(TUN_ADDRESS, 32)
                .addDnsServer(DNS_ADDRESS)
                .addRoute("0.0.0.0", 0)
            if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)

            var added = 0
            for (pkg in wanted) {
                try {
                    builder.addAllowedApplication(pkg)
                    added++
                } catch (_: PackageManager.NameNotFoundException) {
                    AppState.addLog("$pkg is not installed")
                }
            }
            // With no allowed application Android would route EVERY app, so stop here.
            if (added == 0) {
                shutdown(VpnStatus.Failed("Enable at least one installed music app"))
                return
            }

            val fd = builder.establish()
            if (fd == null) {
                shutdown(VpnStatus.Failed("VPN permission is missing"))
                return
            }
            tun = fd

            val newEngine = TunnelEngine(
                output = { packet -> Os.write(fd.fileDescriptor, packet, 0, packet.size) },
                // Music-only compatibility mode: all music-app hosts pass unchanged.
                hostFilter = { false },
                blockListener = { _, _ -> },
                virtualDns = InetAddress.getByName(DNS_ADDRESS),
                upstreamDns = ::systemDns,
                mtu = MTU,
                protectSocket = { protect(it) },
                protectDatagram = { protect(it) },
            )
            engine = newEngine
            reading = true
            reader = Thread({ readLoop(fd, newEngine) }, "tun-reader").apply { start() }
            AppState.vpnStatus.value = VpnStatus.Running
            AppState.addLog("Music-only compatibility tunnel started for $added app(s); no ad or playback filtering")
        } catch (e: Exception) {
            shutdown(VpnStatus.Failed(e.message ?: e.javaClass.simpleName))
        }
    }

    private fun readLoop(fd: ParcelFileDescriptor, engine: TunnelEngine) {
        val buffer = ByteArray(32767)
        val descriptor = fd.fileDescriptor
        val poll = StructPollfd().apply {
            this.fd = descriptor
            events = OsConstants.POLLIN.toShort()
        }
        try {
            while (reading) {
                if (Os.poll(arrayOf(poll), 250) <= 0) continue
                val n = try {
                    Os.read(fd.fileDescriptor, buffer, 0, buffer.size)
                } catch (e: ErrnoException) {
                    if (e.errno == OsConstants.EAGAIN) continue else throw e
                }
                if (n > 0) {
                    // A malformed packet must not take the whole tunnel down.
                    runCatching { engine.handlePacket(buffer, n) }
                }
            }
        } catch (e: Exception) {
            if (reading) AppState.addLog("Tunnel read error: ${e.message}")
        }
    }

    private fun closeTunnel() {
        reading = false
        reader?.join(1000)
        reader = null
        engine?.stop()
        engine = null
        runCatching { tun?.close() }
        tun = null
    }

    private fun shutdown(status: VpnStatus) {
        closeTunnel()
        AppState.vpnStatus.value = status
        if (status is VpnStatus.Failed) AppState.addLog(status.message)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    /** The resolver of the real network (this app itself is outside the VPN). */
    private fun systemDns(): InetAddress {
        val cm = getSystemService(ConnectivityManager::class.java)
        val server = cm.getLinkProperties(cm.activeNetwork)?.dnsServers
            ?.firstOrNull { it is Inet4Address && it.hostAddress != DNS_ADDRESS }
        return server ?: InetAddress.getByName("1.1.1.1")
    }

    private fun goForeground() {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL, "Music Shield status", NotificationManager.IMPORTANCE_LOW)
        )
        val open = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        val stop = PendingIntent.getService(
            this, 1, Intent(this, AdBlockVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE
        )
        val notification = Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("Music Shield is protecting the connection")
            .setContentText("Selected music apps only; content is not modified")
            .setContentIntent(open)
            .setOngoing(true)
            .addAction(Notification.Action.Builder(null, "Stop", stop).build())
            .build()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(1, notification)
        }
    }

    companion object {
        private const val ACTION_STOP = "com.nkwali.musicshield.STOP"
        private const val CHANNEL = "vpn"
        private const val MTU = 1500
        private const val TUN_ADDRESS = "10.111.222.1"
        private const val DNS_ADDRESS = "10.111.222.2"

        fun start(context: Context) {
            context.startForegroundService(Intent(context, AdBlockVpnService::class.java))
        }

        fun stop(context: Context) {
            context.startService(
                Intent(context, AdBlockVpnService::class.java).setAction(ACTION_STOP)
            )
        }
    }
}
