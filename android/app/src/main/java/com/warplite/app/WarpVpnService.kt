package com.warplite.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor

class WarpVpnService : VpnService() {
    companion object {
        const val ACTION_CONNECT = "com.warplite.app.CONNECT"
        const val ACTION_DISCONNECT = "com.warplite.app.DISCONNECT"
        const val EXTRA_ARGS = "connect_args"
        private const val CHANNEL_ID = "warp_lite_vpn"
        private const val NOTIF_ID = 1001
    }

    private var tunInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_DISCONNECT) {
            stopTunnel()
            return START_NOT_STICKY
        }

        val args = intent?.getStringExtra(EXTRA_ARGS) ?: "--h2"
        startForegroundNotification("Connecting ($args)...")

        WarpCore.nativeInit(filesDir.absolutePath, this)

        val ips = WarpCore.nativeGetTunIps(args).split(",")
        val tunV4 = ips.getOrNull(0)?.takeIf { it.isNotBlank() } ?: "172.16.0.2"
        val tunV6 = ips.getOrNull(1)?.takeIf { it.isNotBlank() } ?: "2606:4700:110:8486::2"
        val tunMtu = parseMtu(args)
        val builder = Builder()
            .setSession("warp-lite")
            .setMtu(tunMtu)
            .addAddress(tunV4, 32)
            .addAddress(tunV6, 128)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .addDnsServer("1.1.1.1")
            .addDnsServer("2606:4700:4700::1111")

        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Exception) {
        }

        tunInterface = builder.establish()
        val pfd = tunInterface
        if (pfd == null) {
            stopSelf()
            return START_NOT_STICKY
        }

        val fd = pfd.detachFd()
        val err = WarpCore.nativeStartTunnel(fd, args)
        if (err.isNotEmpty()) {
            stopTunnel()
            return START_NOT_STICKY
        }

        startForegroundNotification("Connected • $args")
        return START_STICKY
    }

    private fun parseMtu(args: String): Int {
        val tokens = args.trim().split(Regex("\\s+"))
        for (i in tokens.indices) {
            val tok = tokens[i]
            val raw = when {
                tok.startsWith("--mtu=") -> tok.removePrefix("--mtu=")
                tok == "--mtu" && i + 1 < tokens.size -> tokens[i + 1]
                else -> null
            }
            val parsed = raw?.toIntOrNull()
            if (parsed != null && parsed in 576..9000) {
                return parsed
            }
        }
        return 1280
    }

    private fun stopTunnel() {
        WarpCore.nativeStopTunnel()
        try {
            tunInterface?.close()
        } catch (_: Exception) {
        }
        tunInterface = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        WarpCore.nativeStopTunnel()
        try {
            tunInterface?.close()
        } catch (_: Exception) {
        }
        tunInterface = null
        super.onDestroy()
    }

    private fun startForegroundNotification(statusText: String) {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "warp-lite VPN",
                NotificationManager.IMPORTANCE_LOW
            )
            nm.createNotificationChannel(ch)
        }

        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, WarpVpnService::class.java).apply { action = ACTION_DISCONNECT },
            PendingIntent.FLAG_IMMUTABLE
        )

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        val notif = builder
            .setContentTitle("warp-lite")
            .setContentText(statusText)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(openIntent)
            .addAction(
                Notification.Action.Builder(
                    null,
                    "Disconnect",
                    stopIntent
                ).build()
            )
            .setOngoing(true)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }
}
