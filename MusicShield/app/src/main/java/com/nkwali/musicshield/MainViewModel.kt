package com.nkwali.musicshield

import android.app.Application
import android.content.pm.PackageManager
import android.net.VpnService
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

data class DeviceState(
    val vpnGranted: Boolean = false,
    val youtubeInstalled: Boolean = false,
    val spotifyInstalled: Boolean = false,
)

class MainViewModel(app: Application) : AndroidViewModel(app) {
    val settings = AppState.settings
    val log = AppState.log
    val vpnStatus = AppState.vpnStatus
    private val _device = MutableStateFlow(DeviceState())
    val device = _device.asStateFlow()
    private var restart: Job? = null

    fun refresh() {
        val context = getApplication<Application>()
        fun installed(pkg: String) = try {
            context.packageManager.getPackageInfo(pkg, 0)
            true
        } catch (_: PackageManager.NameNotFoundException) {
            false
        }
        _device.value = DeviceState(
            vpnGranted = VpnService.prepare(context) == null,
            youtubeInstalled = installed(MusicPackages.YOUTUBE_MUSIC),
            spotifyInstalled = installed(MusicPackages.SPOTIFY),
        )
    }

    fun startVpn() {
        AdBlockVpnService.start(getApplication())
        refresh()
    }

    fun stopVpn() = AdBlockVpnService.stop(getApplication())
    fun setYoutube(on: Boolean) = changeApps { it.copy(youtube = on) }
    fun setSpotify(on: Boolean) = changeApps { it.copy(spotify = on) }
    fun clearStats() = AppState.clear()

    private fun changeApps(change: (Settings) -> Settings) {
        AppState.updateSettings(change)
        if (vpnStatus.value != VpnStatus.Running) return
        restart?.cancel()
        restart = viewModelScope.launch {
            delay(400)
            AdBlockVpnService.start(getApplication())
        }
    }
}
