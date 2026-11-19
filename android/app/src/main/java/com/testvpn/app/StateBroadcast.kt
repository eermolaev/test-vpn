package com.testvpn.app

import android.content.Context
import android.content.Intent
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.distinctUntilChangedBy
import kotlinx.coroutines.launch

/**
 * Broadcasts tunnel state changes to apps holding
 * com.testvpn.app.permission.CONTROL. Extras: "state" (stopped, connecting,
 * connected, reconnecting, failed) and "transport".
 */
object StateBroadcast {
    const val ACTION = "com.testvpn.app.STATE"
    const val PERMISSION = "com.testvpn.app.permission.CONTROL"

    fun start(ctx: Context) {
        val app = ctx.applicationContext
        CoroutineScope(SupervisorJob() + Dispatchers.Main).launch {
            VpnState.status
                .distinctUntilChangedBy { it.state to it.transport }
                .collect { send(app, it) }
        }
    }

    fun send(ctx: Context, st: Status) {
        val i = Intent(ACTION)
            .putExtra("state", st.state)
            .putExtra("transport", st.transport)
        ctx.sendBroadcast(i, PERMISSION)
    }
}
