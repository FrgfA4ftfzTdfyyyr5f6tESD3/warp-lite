package com.warplite.app

import android.net.VpnService

object WarpCore {
    init {
        System.loadLibrary("c++_shared")
        System.loadLibrary("warp_lite")
    }

    external fun nativeInit(dataDir: String, vpnService: VpnService?): Int
    external fun nativeStartTunnel(tunFd: Int, args: String): String
    external fun nativeStopTunnel()
    external fun nativeIsRunning(): Boolean
    external fun nativeGetLastError(): String
    external fun nativeRunCommand(cmd: String): String
    external fun nativeDrainLogs(): String
    external fun nativeGetTunIps(args: String): String
}
