package com.warplite.app

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.OpenableColumns
import android.view.View
import android.widget.ArrayAdapter
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Spinner
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.google.android.material.button.MaterialButton
import com.google.android.material.card.MaterialCardView
import com.google.android.material.chip.ChipGroup
import com.google.android.material.materialswitch.MaterialSwitch
import java.io.File
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {

    private data class ModeEntry(val label: String, val baseArgs: String)

    private val modes = listOf(
        ModeEntry("WARP HTTP/2 (--h2)", "--h2"),
        ModeEntry("WARP H2 + Worker WS (--h2 --ws)", "--h2 --ws"),
        ModeEntry("WARP HTTP/3 (--h3)", "--h3"),
        ModeEntry("WARP WireGuard 0xC0 (--wg)", "--wg"),
        ModeEntry("WARP WireGuard Legacy (--wg-legacy)", "--wg-legacy"),
        ModeEntry("Custom WireGuard .conf (--wg-conf)", "--wg-conf"),
        ModeEntry("Proton Direct (--proton)", "--proton"),
        ModeEntry("2-Tunnel Permanent (H2 -> Proton)", "--h2 --proton"),
        ModeEntry("2-Tunnel Roam (H2 -> Proton)", "--h2 --roam --proton"),
        ModeEntry("3-Tunnel H3 Roam (H2 -> Proton -> H3)", "--h2 --roam --proton --h3"),
        ModeEntry("3-Tunnel WG Roam (H2 -> Proton -> WG)", "--h2 --roam --proton --wg"),
        ModeEntry("Proton over TURN (--proton --turn)", "--proton --turn"),
        ModeEntry("Custom .conf over TURN (--wg-conf --turn)", "--wg-conf --turn")
    )

    private val scanProtos = listOf("--all", "--h2", "--h3", "--wg")
    private val turnProtos = listOf(
        "default", "udp", "udp4", "udp6", "tcp", "tcp4", "tcp6", "tls", "tls4", "tls6"
    )

    private val executor = Executors.newSingleThreadExecutor()
    private val uiHandler = Handler(Looper.getMainLooper())

    private lateinit var tvStatus: TextView
    private lateinit var tvLog: TextView
    private lateinit var btnConnect: MaterialButton
    private lateinit var spinnerMode: Spinner
    private lateinit var chipStack: ChipGroup
    private lateinit var etProtonCc: EditText
    private lateinit var etMtu: EditText
    private lateinit var swNoPq: MaterialSwitch
    private lateinit var swH2Verify: MaterialSwitch
    private lateinit var etSni: EditText
    private lateinit var etCoverFile: EditText
    private lateinit var etWgConf: EditText
    private lateinit var etWsUri: EditText
    private lateinit var etWsCountry: EditText
    private lateinit var etWsDomains: EditText
    private lateinit var swWsSync: MaterialSwitch
    private lateinit var spinnerTurnProto: Spinner
    private lateinit var etTurnPort: EditText
    private lateinit var etTurnServer: EditText
    private lateinit var etTurnUser: EditText
    private lateinit var etTurnPass: EditText
    private lateinit var etTurnRealm: EditText
    private lateinit var etTurnSni: EditText
    private lateinit var swTurnSave: MaterialSwitch
    private lateinit var etExtraArg: EditText
    private lateinit var spinnerScanProto: Spinner
    private lateinit var etScanLimit: EditText

    private val vpnPermLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
            if (res.resultCode == Activity.RESULT_OK) {
                startVpnService()
            } else {
                appendLog("VPN permission denied by user.")
            }
        }

    private val pickCoverLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            uri?.let { copyUriToFilesDir(it, "cover_selected.hex")?.let { path -> etCoverFile.setText(path) } }
        }

    private val pickWgConfLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            uri?.let { copyUriToFilesDir(it, "custom_wg.conf")?.let { path -> etWgConf.setText(path) } }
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
        etProtonCc = findViewById(R.id.etProtonCc)
        etMtu = findViewById(R.id.etMtu)
        swNoPq = findViewById(R.id.swNoPq)
        swH2Verify = findViewById(R.id.swH2Verify)
        etSni = findViewById(R.id.etSni)
        etCoverFile = findViewById(R.id.etCoverFile)
        etWgConf = findViewById(R.id.etWgConf)
        etWsUri = findViewById(R.id.etWsUri)
        etWsCountry = findViewById(R.id.etWsCountry)
        etWsDomains = findViewById(R.id.etWsDomains)
        swWsSync = findViewById(R.id.swWsSync)
        spinnerTurnProto = findViewById(R.id.spinnerTurnProto)
        etTurnPort = findViewById(R.id.etTurnPort)
        etTurnServer = findViewById(R.id.etTurnServer)
        etTurnUser = findViewById(R.id.etTurnUser)
        etTurnPass = findViewById(R.id.etTurnPass)
        etTurnRealm = findViewById(R.id.etTurnRealm)
        etTurnSni = findViewById(R.id.etTurnSni)
        swTurnSave = findViewById(R.id.swTurnSave)
        etExtraArg = findViewById(R.id.etExtraArg)
        spinnerScanProto = findViewById(R.id.spinnerScanProto)
        etScanLimit = findViewById(R.id.etScanLimit)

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
        spinnerTurnProto.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_dropdown_item,
            turnProtos
        )
        spinnerScanProto.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_dropdown_item,
            scanProtos
        )

        val layoutAdvanced = findViewById<LinearLayout>(R.id.layoutAdvanced)
        val btnToggleAdvanced = findViewById<MaterialButton>(R.id.btnToggleAdvanced)
        btnToggleAdvanced.setOnClickListener {
            val show = layoutAdvanced.visibility != View.VISIBLE
            layoutAdvanced.visibility = if (show) View.VISIBLE else View.GONE
            btnToggleAdvanced.text = if (show) {
                "Hide Advanced Flags"
            } else {
                "Show Advanced Flags (SNI / WS / TURN / Cover / .conf)"
            }
        }

        val cardTools = findViewById<MaterialCardView>(R.id.cardTools)
        val btnToggleTools = findViewById<MaterialButton>(R.id.btnToggleTools)
        btnToggleTools.setOnClickListener {
            val show = cardTools.visibility != View.VISIBLE
            cardTools.visibility = if (show) View.VISIBLE else View.GONE
        }

        findViewById<MaterialButton>(R.id.btnPickCover).setOnClickListener {
            pickCoverLauncher.launch(arrayOf("*/*"))
        }
        findViewById<MaterialButton>(R.id.btnPickWgConf).setOnClickListener {
            pickWgConfLauncher.launch(arrayOf("*/*"))
        }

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
            val proto = scanProtos[spinnerScanProto.selectedItemPosition]
            val limit = etScanLimit.text.toString().trim().toIntOrNull() ?: 40
            runCliTask("scan $proto --limit $limit")
        }
        findViewById<MaterialButton>(R.id.btnRefresh).setOnClickListener {
            runCliTask("refresh")
        }
        findViewById<MaterialButton>(R.id.btnRotateKeys).setOnClickListener {
            runCliTask("rotate-keys")
        }
        findViewById<MaterialButton>(R.id.btnReset).setOnClickListener {
            runCliTask("reset")
        }
        findViewById<MaterialButton>(R.id.btnProtonSync).setOnClickListener {
            runCliTask("proton sync")
        }
        findViewById<MaterialButton>(R.id.btnProtonSelect).setOnClickListener {
            val cc = etProtonCc.text.toString().trim()
            val stack = when (chipStack.checkedChipId) {
                R.id.chipIpv6 -> " -6"
                R.id.chipIpv4 -> " -4"
                else -> ""
            }
            val cmd = if (cc.isNotEmpty()) "proton select $cc$stack" else "proton select$stack"
            runCliTask(cmd.trim())
        }
        findViewById<MaterialButton>(R.id.btnProtonLogout).setOnClickListener {
            runCliTask("proton logout")
        }
        findViewById<MaterialButton>(R.id.btnClearLog).setOnClickListener {
            tvLog.text = ""
        }

        uiHandler.post(statusPoller)
    }

    override fun onDestroy() {
        uiHandler.removeCallbacks(statusPoller)
        super.onDestroy()
    }

    private fun copyUriToFilesDir(uri: Uri, fallbackName: String): String? {
        return try {
            var name = fallbackName
            contentResolver.query(uri, null, null, null, null)?.use { cursor ->
                val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0 && cursor.moveToFirst()) {
                    cursor.getString(idx)?.takeIf { it.isNotBlank() }?.let { name = it }
                }
            }
            val outFile = File(filesDir, name)
            contentResolver.openInputStream(uri)?.use { input ->
                outFile.outputStream().use { output -> input.copyTo(output) }
            }
            appendLog("Imported file: ${outFile.name}")
            outFile.name
        } catch (t: Throwable) {
            appendLog("File import failed: ${t.message}")
            null
        }
    }

    private fun buildConnectArgs(): String {
        val parts = mutableListOf<String>()
        val base = modes[spinnerMode.selectedItemPosition].baseArgs
        val protonCc = etProtonCc.text.toString().trim()
        val wgConf = etWgConf.text.toString().trim()
        val wsUri = etWsUri.text.toString().trim()

        for (tok in base.split(" ")) {
            parts.add(tok)
            if (tok == "--proton" && protonCc.isNotEmpty()) {
                parts.add(protonCc)
            } else if (tok == "--wg-conf" && wgConf.isNotEmpty()) {
                parts.add(wgConf)
            } else if (tok == "--ws" && wsUri.isNotEmpty()) {
                parts.add(wsUri)
            } else if (tok == "--turn") {
                val turnServer = etTurnServer.text.toString().trim()
                if (turnServer.isNotEmpty()) parts.add(turnServer)
            }
        }

        when (chipStack.checkedChipId) {
            R.id.chipIpv6 -> parts.add("-6")
            R.id.chipIpv4 -> parts.add("-4")
        }

        etMtu.text.toString().trim().toIntOrNull()?.let { mtu ->
            parts.add("--mtu")
            parts.add(mtu.toString())
        }
        if (swNoPq.isChecked) parts.add("--no-pq")
        if (swH2Verify.isChecked) parts.add("--h2-verify")
        etSni.text.toString().trim().takeIf { it.isNotEmpty() }?.let {
            parts.add("--sni"); parts.add(it)
        }
        etCoverFile.text.toString().trim().takeIf { it.isNotEmpty() }?.let {
            parts.add("--cover-file"); parts.add(it)
        }
        etWsCountry.text.toString().trim().takeIf { it.isNotEmpty() }?.let {
            parts.add("--ws-country"); parts.add(it)
        }
        etWsDomains.text.toString().trim().takeIf { it.isNotEmpty() }?.let {
            parts.add("--ws-domains"); parts.add(it)
        }
        if (swWsSync.isChecked) parts.add("--ws-sync")

        val turnProto = turnProtos[spinnerTurnProto.selectedItemPosition]
        if (turnProto != "default") {
            parts.add("--turn-proto"); parts.add(turnProto)
        }
        etTurnPort.text.toString().trim().toIntOrNull()?.let {
            parts.add("--turn-port"); parts.add(it.toString())
        }
        etTurnUser.text.toString().trim().takeIf { it.isNotEmpty() }?.let {
            parts.add("--turn-user"); parts.add(it)
        }
        etTurnPass.text.toString().trim().takeIf { it.isNotEmpty() }?.let {
            parts.add("--turn-pass"); parts.add(it)
        }
        etTurnRealm.text.toString().trim().takeIf { it.isNotEmpty() }?.let {
            parts.add("--turn-realm"); parts.add(it)
        }
        etTurnSni.text.toString().trim().takeIf { it.isNotEmpty() }?.let {
            parts.add("--turn-sni"); parts.add(it)
        }
        if (swTurnSave.isChecked) parts.add("--turn-save")

        val extra = etExtraArg.text.toString().trim()
        if (extra.isNotEmpty()) parts.add(extra)

        return parts.joinToString(" ")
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
