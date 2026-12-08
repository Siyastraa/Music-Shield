package com.nkwali.musicshield

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class Settings(
    val youtube: Boolean = true,
    val spotify: Boolean = true,
) {
    fun enabled(pkg: String) = when (pkg) {
        MusicPackages.YOUTUBE_MUSIC -> youtube
        MusicPackages.SPOTIFY -> spotify
        else -> false
    }
}

data class Stats(val blocked: Long = 0)

sealed interface VpnStatus {
    data object Stopped : VpnStatus
    data object Starting : VpnStatus
    data object Running : VpnStatus
    data class Failed(val message: String) : VpnStatus
}

/** Process-wide state shared by the service and the UI. */
object AppState {
    private lateinit var prefs: SharedPreferences
    private val _settings = MutableStateFlow(Settings())
    val settings = _settings.asStateFlow()
    private val _stats = MutableStateFlow(Stats())
    val stats = _stats.asStateFlow()
    private val _log = MutableStateFlow<List<String>>(emptyList())
    val log = _log.asStateFlow()
    val vpnStatus = MutableStateFlow<VpnStatus>(VpnStatus.Stopped)

    fun init(context: Context) {
        prefs = context.getSharedPreferences("music_shield", Context.MODE_PRIVATE)
        _settings.value = Settings(
            youtube = prefs.getBoolean("youtube", true),
            spotify = prefs.getBoolean("spotify", true),
        )
        _stats.value = Stats(prefs.getLong("blocked", 0))
    }

    fun updateSettings(change: (Settings) -> Settings) {
        _settings.update(change)
        val s = _settings.value
        prefs.edit().putBoolean("youtube", s.youtube).putBoolean("spotify", s.spotify).apply()
    }

    fun recordBlocked(kind: String, host: String) {
        _stats.update { it.copy(blocked = it.blocked + 1) }
        prefs.edit().putLong("blocked", _stats.value.blocked).apply()
        addLog("Blocked ($kind) $host")
    }

    fun addLog(message: String) {
        val time = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
        _log.update { (listOf("$time  $message") + it).take(200) }
    }

    fun clear() {
        _stats.value = Stats()
        _log.value = emptyList()
        prefs.edit().remove("blocked").apply()
    }
}
