package com.nkwali.musicshield

import android.app.Activity
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle

private val DarkColors = darkColorScheme(
    primary = Color(0xFF4ADE80),
    onPrimary = Color(0xFF052E16),
    background = Color(0xFF0E1110),
    surface = Color(0xFF0E1110),
)

class MainActivity : ComponentActivity() {
    private val viewModel: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            MaterialTheme(colorScheme = DarkColors) { App(viewModel) }
        }
    }

    override fun onResume() {
        super.onResume()
        viewModel.refresh()
    }
}

@Composable
private fun App(viewModel: MainViewModel) {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var webService by rememberSaveable { mutableStateOf(WebService.YOUTUBE) }
    val context = LocalContext.current
    val players = remember { WebPlayers(context) }
    DisposableEffect(Unit) { onDispose { players.destroy() } }

    Scaffold(
        topBar = {
            TabRow(selectedTabIndex = tab, modifier = Modifier.statusBarsPadding()) {
                listOf("Shield", "Web player").forEachIndexed { i, title ->
                    Tab(selected = tab == i, onClick = { tab = i }, text = { Text(title) })
                }
            }
        },
    ) { padding ->
        if (tab == 0) ShieldScreen(viewModel, Modifier.padding(padding))
        else WebPlayerScreen(players, webService, { webService = it }, Modifier.padding(padding))
    }
}

@Composable
private fun ShieldScreen(viewModel: MainViewModel, modifier: Modifier) {
    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val log by viewModel.log.collectAsStateWithLifecycle()
    val status by viewModel.vpnStatus.collectAsStateWithLifecycle()
    val device by viewModel.device.collectAsStateWithLifecycle()
    val context = LocalContext.current

    var startAfterConsent by remember { mutableStateOf(false) }
    val vpnConsent = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK && startAfterConsent) viewModel.startVpn()
        viewModel.refresh()
    }
    fun requestVpn(thenStart: Boolean) {
        startAfterConsent = thenStart
        val intent = VpnService.prepare(context)
        if (intent != null) vpnConsent.launch(intent)
        else if (thenStart) viewModel.startVpn()
        else viewModel.refresh()
    }

    val running = status == VpnStatus.Running || status == VpnStatus.Starting

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
                Button(
                    onClick = { if (running) viewModel.stopVpn() else requestVpn(thenStart = true) },
                    modifier = Modifier.fillMaxWidth().height(64.dp),
                    colors = if (running) ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ) else ButtonDefaults.buttonColors(),
                ) { Text(if (running) "Stop protection" else "Start protection") }
                Text(
                    when (val s = status) {
                        VpnStatus.Stopped -> "Not connected"
                        VpnStatus.Starting -> "Connecting…"
                        VpnStatus.Running -> "Connected: selected music apps are routed locally"
                        is VpnStatus.Failed -> "Failed: ${s.message}"
                    },
                    modifier = Modifier.padding(top = 8.dp),
                )
            }
        }
        item {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp)) {
                    SwitchRow("YouTube Music", installedText(device.youtubeInstalled), settings.youtube, viewModel::setYoutube)
                    SwitchRow("Spotify", installedText(device.spotifyInstalled), settings.spotify, viewModel::setSpotify)
                    Text(
                        "Only the selected music apps use this local on-device tunnel. Music Shield does not block ads, alter playback, inspect account data, or send traffic to a remote VPN.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        }
        item {
            PermissionCard("VPN access", "Routes only the selected music apps through the local tunnel.", device.vpnGranted) {
                requestVpn(thenStart = false)
            }
        }
        item {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text("Activity log", Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
                TextButton(onClick = viewModel::clearStats) { Text("Clear") }
            }
        }
        if (log.isEmpty()) item { Text("Nothing yet. Start the local music-app tunnel.") }
        items(log) { Text(it, style = MaterialTheme.typography.bodySmall) }
    }
}

private fun installedText(installed: Boolean) = if (installed) "Installed" else "Not installed"

@Composable
private fun SwitchRow(title: String, subtitle: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title)
            Text(subtitle, style = MaterialTheme.typography.bodySmall)
        }
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

@Composable
private fun PermissionCard(title: String, detail: String, granted: Boolean, onGrant: () -> Unit) {
    Card(Modifier.fillMaxWidth()) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.titleSmall)
                Text(detail, style = MaterialTheme.typography.bodySmall)
            }
            if (granted) Text("Granted", color = MaterialTheme.colorScheme.primary)
            else OutlinedButton(onClick = onGrant) { Text("Grant") }
        }
    }
}

