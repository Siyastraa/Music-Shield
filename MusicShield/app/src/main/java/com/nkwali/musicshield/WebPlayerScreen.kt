package com.nkwali.musicshield

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.view.ViewGroup
import android.webkit.CookieManager
import android.webkit.PermissionRequest
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.key
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView

enum class WebService(val label: String, val url: String) {
    YOUTUBE("YouTube Music", "https://music.youtube.com/"),
    SPOTIFY("Spotify", "https://open.spotify.com/"),
}

class WebPlayers(private val context: Context) {
    private val views = mutableMapOf<WebService, WebView>()
    fun get(service: WebService): WebView = views.getOrPut(service) {
        createPlayer(context).apply { loadUrl(service.url) }
    }
    fun destroy() {
        views.values.forEach {
            (it.parent as? ViewGroup)?.removeView(it)
            it.destroy()
        }
        views.clear()
    }
}

@Composable
fun WebPlayerScreen(
    players: WebPlayers,
    selected: WebService,
    onSelect: (WebService) -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            WebService.entries.forEach {
                FilterChip(selected = it == selected, onClick = { onSelect(it) }, label = { Text(it.label) })
            }
        }
        key(selected) {
            val web = players.get(selected)
            val activity = LocalContext.current as? Activity
            BackHandler { if (web.canGoBack()) web.goBack() else activity?.moveTaskToBack(true) }
            AndroidView(modifier = Modifier.fillMaxSize(), factory = {
                (web.parent as? ViewGroup)?.removeView(web)
                web
            })
        }
    }
}

private val navigationHosts = listOf("youtube.com", "google.com", "google.co.za", "spotify.com")

private fun desktopUserAgent(context: Context): String {
    val version = Regex("""Chrome/(\d+)""")
        .find(WebSettings.getDefaultUserAgent(context))?.groupValues?.get(1) ?: "130"
    return "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) " +
        "Chrome/$version.0.0.0 Safari/537.36"
}

@SuppressLint("SetJavaScriptEnabled")
private fun createPlayer(context: Context): WebView = WebView(context).apply {
    layoutParams = ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)
    settings.apply {
        javaScriptEnabled = true
        domStorageEnabled = true
        mediaPlaybackRequiresUserGesture = false
        userAgentString = desktopUserAgent(context)
        useWideViewPort = true
        loadWithOverviewMode = true
        setSupportZoom(true)
        builtInZoomControls = true
        displayZoomControls = false
        allowFileAccess = false
        allowContentAccess = false
        mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
        setSupportMultipleWindows(false)
        setGeolocationEnabled(false)
    }
    CookieManager.getInstance().setAcceptCookie(true)
    CookieManager.getInstance().setAcceptThirdPartyCookies(this, false)
    webViewClient = object : WebViewClient() {
        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
            if (!request.isForMainFrame) return false
            val host = request.url.host.orEmpty()
            return !(request.url.scheme == "https" && navigationHosts.any { host == it || host.endsWith(".$it") })
        }
    }
    webChromeClient = object : WebChromeClient() {
        override fun onPermissionRequest(request: PermissionRequest) {
            val drm = PermissionRequest.RESOURCE_PROTECTED_MEDIA_ID
            if (request.origin.host == "open.spotify.com" && drm in request.resources) request.grant(arrayOf(drm))
            else request.deny()
        }
    }
}
