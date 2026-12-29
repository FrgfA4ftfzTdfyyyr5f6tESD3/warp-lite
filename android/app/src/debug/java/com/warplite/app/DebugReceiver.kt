package com.warplite.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import androidx.core.content.ContextCompat
import java.util.concurrent.Executors

/**
 * Debug-only ADB controller (`src/debug/` — never included in release builds).
 * Usage via adb:
 *   adb shell am broadcast -n com.warplite.app/.DebugReceiver -a com.warplite.app.DEBUG_CMD --es cmd "register --force"
 *   adb shell am broadcast -n com.warplite.app/.DebugReceiver -a com.warplite.app.DEBUG_CMD --es cmd "connect" --es args "--h2 -6"
 *   adb shell am broadcast -n com.warplite.app/.DebugReceiver -a com.warplite.app.DEBUG_CMD --es cmd "disconnect"
 */
class DebugReceiver : BroadcastReceiver() {
    companion object {
        private const val TAG = "warp-lite-adb"
        private val exec = Executors.newSingleThreadExecutor()
    }

    override fun onReceive(context: Context, intent: Intent) {
        val cmd = intent.getStringExtra("cmd")?.trim() ?: return
        val args = intent.getStringExtra("args")?.trim() ?: "--h2"
        Log.i(TAG, "Received DEBUG_CMD: cmd='$cmd' args='$args'")

        WarpCore.nativeInit(context.filesDir.absolutePath, null)

        when (cmd) {
            "connect" -> {
                val svc = Intent(context, WarpVpnService::class.java).apply {
                    action = WarpVpnService.ACTION_CONNECT
                    putExtra(WarpVpnService.EXTRA_ARGS, args)
                }
                ContextCompat.startForegroundService(context, svc)
                Log.i(TAG, "Started WarpVpnService with args: $args")
            }
            "disconnect" -> {
                val svc = Intent(context, WarpVpnService::class.java).apply {
                    action = WarpVpnService.ACTION_DISCONNECT
                }
                context.startService(svc)
                Log.i(TAG, "Requested WarpVpnService disconnect")
            }
            else -> {
                val pending = goAsync()
                exec.execute {
                    try {
                        val out = WarpCore.nativeRunCommand(cmd)
                        Log.i(TAG, "Command '$cmd' result: $out")
                    } catch (t: Throwable) {
                        Log.e(TAG, "Command '$cmd' failed", t)
                    } finally {
                        pending.finish()
                    }
                }
            }
        }
    }
}
