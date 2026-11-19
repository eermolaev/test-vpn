package com.testvpn.app

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle

/**
 * Lets other apps (e.g. a TV remote helper) turn the VPN on and off:
 *
 *     startActivity(Intent("com.testvpn.app.action.CONNECT").setPackage("com.testvpn.app"))
 *     startActivity(Intent("com.testvpn.app.action.DISCONNECT").setPackage("com.testvpn.app"))
 *
 * The caller needs the dangerous permission com.testvpn.app.permission.CONTROL
 * (grant with `adb shell pm grant <caller> com.testvpn.app.permission.CONTROL`).
 * State changes are broadcast as [StateBroadcast.ACTION] to holders of the
 * same permission.
 *
 * An activity rather than a service: Android does not let another app start
 * our service while we are in the background, and the one-time VPN consent
 * dialog needs an activity anyway. It has no UI and finishes at once.
 */
class ControlActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        when (intent?.action) {
            ACTION_CONNECT -> {
                val consent = VpnService.prepare(this)
                if (consent != null) {
                    // First use: the system asks the user to allow the VPN.
                    startActivityForResult(consent, REQ_CONSENT)
                    return
                }
                connect()
            }
            ACTION_DISCONNECT -> {
                TestVpnService.disconnect(this)
                // Report "stopped" even when nothing was running.
                StateBroadcast.send(this, Status())
            }
        }
        finish()
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_CONSENT) {
            if (resultCode == RESULT_OK) connect() else VpnState.log("разрешение на VPN не выдано")
        }
        finish()
    }

    private fun connect() {
        val st = VpnState.status.value
        if (st.state == "connected" || st.state == "connecting" || st.state == "reconnecting") {
            // Already up or on its way: just tell the caller where it stands.
            StateBroadcast.send(this, st)
            return
        }
        TestVpnService.connect(this)
    }

    companion object {
        const val ACTION_CONNECT = "com.testvpn.app.action.CONNECT"
        const val ACTION_DISCONNECT = "com.testvpn.app.action.DISCONNECT"
        private const val REQ_CONSENT = 1
    }
}
