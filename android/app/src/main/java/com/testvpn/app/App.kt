package com.testvpn.app

import android.app.Application

class App : Application() {
    override fun onCreate() {
        super.onCreate()
        Repo.init(this)
        StateBroadcast.start(this)
    }
}
