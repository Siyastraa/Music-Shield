package com.nkwali.musicshield

import android.app.Application

class MusicShieldApp : Application() {
    override fun onCreate() {
        super.onCreate()
        AppState.init(this)
    }
}
