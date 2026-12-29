package com.warplite.app

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.ArrayAdapter
import android.widget.EditText
import android.widget.Spinner
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.google.android.material.button.MaterialButton
import com.google.android.material.chip.ChipGroup
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {

    private data class ModeEntry(val label: String, val baseArgs: String)

    private val modes = listOf(
        ModeEntry("WARP HTTP/2 (--h2)", "--h2"),
        ModeEntry("WARP H2 + Worker WS (--h2 --ws)", "--h2 --ws"),
        ModeEntry("WARP HTTP/3 (--h3)", "--h3"),
        ModeEntry("WARP WireGuard 0xC0 (--wg)", "--wg"),
        ModeEntry("WARP WireGuard Legacy (--wg-legacy)", "--wg-legacy"),
        ModeEntry("Proton Direct (--proton)", "--proton"),
        ModeEntry("2-Tunnel Permanent (H2 -> Proton)", "--h2 --proton"),
        ModeEntry("2-Tunnel Roam (H2 -> Proton)", "--h2 --roam --proton"),
        ModeEntry("3-Tunnel H3 Roam (H2 -> Proton -> H3)", "--h2 --roam --proton --h3"),
        ModeEntry("3-Tunnel WG Roam (H2 -> Proton -> WG)", "--h2 --roam --proton --wg"),
        ModeEntry("Proton over TURN TLS:443", "--proton --turn --turn-proto tls --turn-port 443"),
        ModeEntry("Proton over TURN TCP:3478", "--proton --turn --turn-proto tcp --turn-port 3478"),
        ModeEntry("Proton over TURN UDP:443", "--proton --turn --turn-proto udp --turn-port 443")
    )

    private val executor = Executors.newSingleThreadExecutor()
    private val uiHandler = Handler(Looper.getMainLooper())

    private lateinit var tvStatus: TextView
    private lateinit var tvLog: TextView
    private lateinit var btnConnect: MaterialButton
    private lateinit var spinnerMode: Spinner
    private lateinit var chipStack: ChipGroup
    private lateinit var etExtraArg: EditText

    private val vpnPermLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
            if (res.resultCode == Activity.RESULT_OK) {
                startVpnService()
            } else {
                appendLog("VPN permission denied by user.")
            }
        }

    private val statusPoller = object : Runnable {
        override fun run() {
            try {
                val logs = WarpCore.nativeDrainLogs()
                if (logs.isNotEmpty()) {
                    appendLog(logs)
                }
                val running = WarpCore.nativeIsRunning()
                val err = WarpCore.nativeGetLastError()
                if (running) {
                    tvStatus.text = "CONNECTED"
                    tvStatus.setTextColor(getColor(R.color.status_green))
                    btnConnect.text = "Disconnect"
                } else {
                    tvStatus.text = if (err.isNotEmpty()) "ERROR" else "DISCONNECTED"
                    tvStatus.setTextColor(
                        getColor(if (err.isNotEmpty()) R.color.status_red else R.color.status_dim)
                    )
                    btnConnect.text = "Connect"
                    if (err.isNotEmpty() && !tvLog.text.contains(err)) {
                        appendLog("Error: $err")
                    }
                }
            } catch (_: Throwable) {
            }
            uiHandler.postDelayed(this, 500)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        tvStatus = findViewById(R.id.tvStatus)
        tvLog = findViewById(R.id.tvLog)
        btnConnect = findViewById(R.id.btnConnect)
        spinnerMode = findViewById(R.id.spinnerMode)
        chipStack = findViewById(R.id.chipStack)
        etExtraArg = findViewById(R.id.etExtraArg)

        try {
            WarpCore.nativeInit(filesDir.absolutePath, null)
        } catch (t: Throwable) {
            appendLog("Init error: ${t.message}")
        }

        spinnerMode.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_dropdown_item,
            modes.map { it.label }
        )

        btnConnect.setOnClickListener {
            if (WarpCore.nativeIsRunning()) {
                val intent = Intent(this, WarpVpnService::class.java).apply {
                    action = WarpVpnService.ACTION_DISCONNECT
                }
                startService(intent)
                appendLog("Disconnecting...")
            } else {
                val prep = VpnService.prepare(this)
                if (prep != null) {
                    vpnPermLauncher.launch(prep)
                } else {
                    startVpnService()
                }
            }
        }

        findViewById<MaterialButton>(R.id.btnRegister).setOnClickListener {
            runCliTask("register --force")
        }
        findViewById<MaterialButton>(R.id.btnScan).setOnClickListener {
            runCliTask("scan --all --limit 40")
        }
        findViewById<MaterialButton>(R.id.btnRefresh).setOnClickListener {
            runCliTask("refresh")
        }

        uiHandler.post(statusPoller)
    }

    override fun onDestroy() {
        uiHandler.removeCallbacks(statusPoller)
        super.onDestroy()
    }

    private fun buildConnectArgs(): String {
        val base = modes[spinnerMode.selectedItemPosition].baseArgs
        val stackFlag = when (chipStack.checkedChipId) {
            R.id.chipIpv6 -> " -6"
            R.id.chipIpv4 -> " -4"
            else -> ""
        }
        val extra = etExtraArg.text.toString().trim()
        return if (extra.isEmpty()) "$base$stackFlag" else "$base$stackFlag $extra"
    }

    private fun startVpnService() {
        val args = buildConnectArgs()
        appendLog("Starting: $args")
        val intent = Intent(this, WarpVpnService::class.java).apply {
            action = WarpVpnService.ACTION_CONNECT
            putExtra(WarpVpnService.EXTRA_ARGS, args)
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun runCliTask(cmd: String) {
        appendLog("Running: warp-lite $cmd ...")
        executor.execute {
            val out = WarpCore.nativeRunCommand(cmd)
            uiHandler.post { appendLog("$cmd -> $out") }
        }
    }

    private fun appendLog(msg: String) {
        val prev = tvLog.text.toString()
        val next = if (prev.isEmpty()) msg else "$prev\n$msg"
        tvLog.text = next
    }
}
