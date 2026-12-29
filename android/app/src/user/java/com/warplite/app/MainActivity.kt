package com.warplite.app

import android.animation.ObjectAnimator
import android.animation.PropertyValuesHolder
import android.animation.ValueAnimator
import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.OpenableColumns
import android.view.LayoutInflater
import android.view.View
import android.widget.ArrayAdapter
import android.widget.EditText
import android.widget.ImageButton
import android.widget.LinearLayout
import android.widget.Spinner
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.google.android.material.bottomsheet.BottomSheetDialog
import com.google.android.material.button.MaterialButton
import com.google.android.material.card.MaterialCardView
import com.google.android.material.chip.ChipGroup
import com.google.android.material.materialswitch.MaterialSwitch
import com.google.android.material.snackbar.Snackbar
import java.io.File
import java.util.concurrent.Executors

class MainActivity : AppCompatActivity() {

    private enum class UiState { DISCONNECTED, CONNECTING, CONNECTED }

    private val executor = Executors.newSingleThreadExecutor()
    private val uiHandler = Handler(Looper.getMainLooper())
    private lateinit var prefs: UserPrefs

    private lateinit var viewStatusDot: View
    private lateinit var tvStatusLabel: TextView
    private lateinit var tvTimerOrStage: TextView
    private lateinit var viewHalo: View
    private lateinit var btnConnectRing: LinearLayout
    private lateinit var tvRingAction: TextView
    private lateinit var cardError: MaterialCardView
    private lateinit var tvErrorMsg: TextView
    private lateinit var chipQuickStack: ChipGroup
    private lateinit var tvModeBadge: TextView
    private lateinit var tvModeTitle: TextView
    private lateinit var tvModeSubtitle: TextView

    private var uiState = UiState.DISCONNECTED
    private var stageText = "Preparing..."
    private var connectedSinceMs = 0L
    private var pulseAnim: ObjectAnimator? = null
    private var activeCoverEt: EditText? = null
    private var activeWgConfEt: EditText? = null

    private val pickCoverLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            uri?.let {
                copyUriToFilesDir(it, "cover_selected.hex")?.let { name ->
                    prefs.coverFile = name
                    activeCoverEt?.setText(name)
                }
            }
        }

    private val pickWgConfLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            uri?.let {
                copyUriToFilesDir(it, "custom_wg.conf")?.let { name ->
                    prefs.wgConf = name
                    activeWgConfEt?.setText(name)
                }
            }
        }

    private val vpnPermLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
            if (res.resultCode == Activity.RESULT_OK) {
                prepareAndStartVpn()
            } else {
                setDisconnected("VPN permission is required to connect.")
            }
        }

    private val poller = object : Runnable {
        override fun run() {
            try {
                // Drain internal logs silently to infer human-friendly stage without exposing raw logs.
                val drained = WarpCore.nativeDrainLogs()
                if (drained.isNotEmpty() && uiState == UiState.CONNECTING) {
                    updateStageFromLogs(drained)
                }

                val running = WarpCore.nativeIsRunning()
                val err = WarpCore.nativeGetLastError()

                if (running) {
                    if (uiState == UiState.DISCONNECTED) {
                        uiState = UiState.CONNECTING
                        stageText = "Connecting..."
                    }
                    if (uiState == UiState.CONNECTING && (drained.contains("[TUN] Attached") ||
                            drained.contains("Routes & DNS active") ||
                            drained.contains("roaming confirmed") ||
                            drained.contains("Handshake completed") ||
                            drained.contains("BRIDGE"))
                    ) {
                        transitionToConnected()
                    }
                } else {
                    if (uiState != UiState.DISCONNECTED) {
                        val friendlyErr = if (err.isNotEmpty()) simplifyError(err) else null
                        setDisconnected(friendlyErr)
                    } else if (err.isNotEmpty() && cardError.visibility != View.VISIBLE) {
                        setDisconnected(simplifyError(err))
                    }
                }

                if (uiState == UiState.CONNECTED && connectedSinceMs > 0L) {
                    val secs = ((System.currentTimeMillis() - connectedSinceMs) / 1000L).coerceAtLeast(0L)
                    tvTimerOrStage.text = String.format(
                        "%02d:%02d:%02d",
                        secs / 3600L,
                        (secs % 3600L) / 60L,
                        secs % 60L
                    )
                }
            } catch (_: Throwable) {
            }
            uiHandler.postDelayed(this, 450)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        prefs = UserPrefs(this)

        viewStatusDot = findViewById(R.id.viewStatusDot)
        tvStatusLabel = findViewById(R.id.tvStatusLabel)
        tvTimerOrStage = findViewById(R.id.tvTimerOrStage)
        viewHalo = findViewById(R.id.viewHalo)
        btnConnectRing = findViewById(R.id.btnConnectRing)
        tvRingAction = findViewById(R.id.tvRingAction)
        cardError = findViewById(R.id.cardError)
        tvErrorMsg = findViewById(R.id.tvErrorMsg)
        chipQuickStack = findViewById(R.id.chipQuickStack)
        tvModeBadge = findViewById(R.id.tvModeBadge)
        tvModeTitle = findViewById(R.id.tvModeTitle)
        tvModeSubtitle = findViewById(R.id.tvModeSubtitle)

        try {
            WarpCore.nativeInit(filesDir.absolutePath, null)
        } catch (_: Throwable) {
        }

        when (prefs.ipStack) {
            "-6" -> chipQuickStack.check(R.id.chipIpv6)
            "-4" -> chipQuickStack.check(R.id.chipIpv4)
            else -> chipQuickStack.check(R.id.chipAuto)
        }
        chipQuickStack.setOnCheckedStateChangeListener { _, checkedIds ->
            prefs.ipStack = when (checkedIds.firstOrNull()) {
                R.id.chipIpv6 -> "-6"
                R.id.chipIpv4 -> "-4"
                else -> "auto"
            }
        }

        refreshModeCard()

        btnConnectRing.setOnClickListener {
            if (uiState != UiState.DISCONNECTED || WarpCore.nativeIsRunning()) {
                disconnectVpn()
            } else {
                cardError.visibility = View.GONE
                val prep = VpnService.prepare(this)
                if (prep != null) {
                    vpnPermLauncher.launch(prep)
                } else {
                    prepareAndStartVpn()
                }
            }
        }

        findViewById<MaterialCardView>(R.id.cardModeSelector).setOnClickListener {
            showModeBottomSheet()
        }

        findViewById<ImageButton>(R.id.btnOptimize).setOnClickListener {
            runQuickOptimize()
        }

        findViewById<ImageButton>(R.id.btnSettings).setOnClickListener {
            showSettingsSheet()
        }

        uiHandler.post(poller)
    }

    override fun onDestroy() {
        pulseAnim?.cancel()
        uiHandler.removeCallbacks(poller)
        super.onDestroy()
    }

    private fun refreshModeCard() {
        val m = VpnModes.byId(prefs.modeId)
        tvModeBadge.text = m.badge
        tvModeTitle.text = m.title
        tvModeSubtitle.text = m.subtitle
    }

    private fun prepareAndStartVpn() {
        setConnecting("Preparing...")
        val mode = VpnModes.byId(prefs.modeId)
        val needsWarpCfg = mode.baseArgs.contains("--h2") ||
            mode.baseArgs.contains("--h3") ||
            mode.baseArgs.contains("--wg") && !mode.baseArgs.contains("--wg-conf")

        val cfgExists = File(filesDir, "config.json").exists()
        if (needsWarpCfg && !cfgExists) {
            stageText = "Registering device..."
            tvTimerOrStage.text = stageText
            executor.execute {
                val reg = WarpCore.nativeRunCommand("register")
                uiHandler.post {
                    if (reg.startsWith("ERROR")) {
                        setDisconnected(simplifyError(reg))
                    } else {
                        launchVpnService()
                    }
                }
            }
        } else {
            launchVpnService()
        }
    }

    private fun launchVpnService() {
        val args = prefs.buildConnectArgs()
        val intent = Intent(this, WarpVpnService::class.java).apply {
            action = WarpVpnService.ACTION_CONNECT
            putExtra(WarpVpnService.EXTRA_ARGS, args)
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun disconnectVpn() {
        val intent = Intent(this, WarpVpnService::class.java).apply {
            action = WarpVpnService.ACTION_DISCONNECT
        }
        startService(intent)
        setDisconnected(null)
    }

    private fun setConnecting(stage: String) {
        uiState = UiState.CONNECTING
        stageText = stage
        tvStatusLabel.text = "Connecting"
        tvStatusLabel.setTextColor(getColor(R.color.accent_cyan))
        viewStatusDot.setBackgroundResource(R.drawable.bg_ring_connecting)
        tvTimerOrStage.text = stage
        tvTimerOrStage.setTextColor(getColor(R.color.accent_cyan))
        btnConnectRing.setBackgroundResource(R.drawable.bg_ring_connecting)
        tvRingAction.text = "CANCEL"
        startHaloPulse()
    }

    private fun transitionToConnected() {
        uiState = UiState.CONNECTED
        connectedSinceMs = System.currentTimeMillis()
        tvStatusLabel.text = "Protected"
        tvStatusLabel.setTextColor(getColor(R.color.status_green))
        viewStatusDot.setBackgroundResource(R.drawable.bg_ring_connected)
        tvTimerOrStage.setTextColor(getColor(R.color.text_primary))
        btnConnectRing.setBackgroundResource(R.drawable.bg_ring_connected)
        tvRingAction.text = "DISCONNECT"
        startHaloPulse()
    }

    private fun setDisconnected(errorMsg: String?) {
        uiState = UiState.DISCONNECTED
        connectedSinceMs = 0L
        pulseAnim?.cancel()
        viewHalo.alpha = 0f
        tvStatusLabel.text = "Not Connected"
        tvStatusLabel.setTextColor(getColor(R.color.status_dim))
        viewStatusDot.setBackgroundResource(R.drawable.bg_ring_idle)
        tvTimerOrStage.text = "00:00:00"
        tvTimerOrStage.setTextColor(getColor(R.color.status_dim))
        btnConnectRing.setBackgroundResource(R.drawable.bg_ring_idle)
        tvRingAction.text = "CONNECT"
        if (!errorMsg.isNullOrBlank()) {
            tvErrorMsg.text = errorMsg
            cardError.visibility = View.VISIBLE
        }
    }

    private fun startHaloPulse() {
        pulseAnim?.cancel()
        viewHalo.alpha = 0.7f
        pulseAnim = ObjectAnimator.ofPropertyValuesHolder(
            viewHalo,
            PropertyValuesHolder.ofFloat(View.SCALE_X, 0.9f, 1.12f),
            PropertyValuesHolder.ofFloat(View.SCALE_Y, 0.9f, 1.12f),
            PropertyValuesHolder.ofFloat(View.ALPHA, 0.65f, 0.12f)
        ).apply {
            duration = 1400L
            repeatCount = ValueAnimator.INFINITE
            repeatMode = ValueAnimator.REVERSE
            start()
        }
    }

    private fun updateStageFromLogs(logs: String) {
        stageText = when {
            logs.contains("COVER-19") -> "Warming UDP path..."
            logs.contains("PHASE 2") || logs.contains("roam") -> "Migrating route..."
            logs.contains("TURN") -> "Allocating TURN relay..."
            logs.contains("Handshake") || logs.contains("TLS") -> "Handshaking..."
            logs.contains("CONNECT-IP") -> "Securing tunnel..."
            else -> stageText
        }
        tvTimerOrStage.text = stageText
    }

    private fun simplifyError(raw: String): String {
        val clean = raw.removePrefix("ERROR:").trim()
        return when {
            clean.contains("timed out", ignoreCase = true) ->
                "Connection timed out. Try switching IPv6/IPv4 or another mode."
            clean.contains("country", ignoreCase = true) -> clean
            clean.contains("TURN relay egress", ignoreCase = true) ->
                "TURN relay requires an IPv4 WireGuard peer endpoint."
            clean.contains("config", ignoreCase = true) ->
                "Configuration missing or invalid. Tap Connect or Optimize to refresh."
            else -> clean.lines().firstOrNull()?.take(140) ?: "Connection failed."
        }
    }

    private fun runQuickOptimize() {
        Snackbar.make(btnConnectRing, "Optimizing endpoints...", Snackbar.LENGTH_SHORT).show()
        executor.execute {
            val res = WarpCore.nativeRunCommand("scan ${prefs.scanProto} --limit ${prefs.scanLimit}")
            uiHandler.post {
                val msg = if (res.startsWith("ERROR")) {
                    simplifyError(res)
                } else {
                    "Best endpoints updated."
                }
                Snackbar.make(btnConnectRing, msg, Snackbar.LENGTH_LONG).show()
            }
        }
    }

    private fun showModeBottomSheet() {
        val sheet = BottomSheetDialog(this)
        val view = LayoutInflater.from(this).inflate(R.layout.dialog_mode_sheet, null)
        val container = view.findViewById<LinearLayout>(R.id.listModeItems)

        var lastCat = ""
        for (mode in VpnModes.all) {
            if (mode.category != lastCat) {
                lastCat = mode.category
                val header = TextView(this).apply {
                    text = lastCat.uppercase()
                    setTextColor(getColor(R.color.status_dim))
                    textSize = 11f
                    setPadding(4, 14, 4, 6)
                }
                container.addView(header)
            }
            val row = LayoutInflater.from(this).inflate(R.layout.item_mode_row, container, false)
            val card = row.findViewById<MaterialCardView>(R.id.cardModeRow)
            row.findViewById<TextView>(R.id.tvRowTitle).text = mode.title
            row.findViewById<TextView>(R.id.tvRowSub).text = mode.subtitle
            row.findViewById<TextView>(R.id.tvRowBadge).text =
                if (mode.id == prefs.modeId) "ACTIVE" else mode.badge
            if (mode.id == prefs.modeId) {
                card.strokeColor = getColor(R.color.accent_cyan)
            }
            card.setOnClickListener {
                prefs.modeId = mode.id
                refreshModeCard()
                sheet.dismiss()
            }
            container.addView(row)
        }

        sheet.setContentView(view)
        sheet.show()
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
            Snackbar.make(btnConnectRing, "Imported ${outFile.name}", Snackbar.LENGTH_SHORT).show()
            outFile.name
        } catch (_: Throwable) {
            Snackbar.make(btnConnectRing, "Failed to import file.", Snackbar.LENGTH_SHORT).show()
            null
        }
    }

    private fun runCleanTool(cmd: String, pendingMsg: String, okMsg: String) {
        Snackbar.make(btnConnectRing, pendingMsg, Snackbar.LENGTH_SHORT).show()
        executor.execute {
            val res = WarpCore.nativeRunCommand(cmd)
            uiHandler.post {
                val msg = if (res.startsWith("ERROR")) simplifyError(res) else okMsg
                Snackbar.make(btnConnectRing, msg, Snackbar.LENGTH_LONG).show()
            }
        }
    }

    private fun showSettingsSheet() {
        val sheet = BottomSheetDialog(this)
        val v = LayoutInflater.from(this).inflate(R.layout.dialog_settings_sheet, null)

        val etProtonCc = v.findViewById<EditText>(R.id.etSetProtonCc)
        val etMtu = v.findViewById<EditText>(R.id.etSetMtu)
        val etSni = v.findViewById<EditText>(R.id.etSetSni)
        val swPq = v.findViewById<MaterialSwitch>(R.id.swSetPq)
        val swH2Verify = v.findViewById<MaterialSwitch>(R.id.swSetH2Verify)
        val etCover = v.findViewById<EditText>(R.id.etSetCover)
        val etWgConf = v.findViewById<EditText>(R.id.etSetWgConf)
        val etWsUri = v.findViewById<EditText>(R.id.etSetWsUri)
        val etWsCountry = v.findViewById<EditText>(R.id.etSetWsCountry)
        val etWsDomains = v.findViewById<EditText>(R.id.etSetWsDomains)
        val swWsSync = v.findViewById<MaterialSwitch>(R.id.swSetWsSync)
        val spTurnProto = v.findViewById<Spinner>(R.id.spinnerSetTurnProto)
        val etTurnPort = v.findViewById<EditText>(R.id.etSetTurnPort)
        val etTurnServer = v.findViewById<EditText>(R.id.etSetTurnServer)
        val etTurnUser = v.findViewById<EditText>(R.id.etSetTurnUser)
        val etTurnPass = v.findViewById<EditText>(R.id.etSetTurnPass)
        val etTurnRealm = v.findViewById<EditText>(R.id.etSetTurnRealm)
        val etTurnSni = v.findViewById<EditText>(R.id.etSetTurnSni)
        val swTurnSave = v.findViewById<MaterialSwitch>(R.id.swSetTurnSave)
        val spScanProto = v.findViewById<Spinner>(R.id.spinnerSetScanProto)
        val etScanLimit = v.findViewById<EditText>(R.id.etSetScanLimit)

        val turnProtos = listOf("default", "udp", "udp4", "udp6", "tcp", "tcp4", "tcp6", "tls", "tls4", "tls6")
        val scanProtos = listOf("--all", "--h2", "--h3", "--wg")
        spTurnProto.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, turnProtos)
        spScanProto.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, scanProtos)

        // Load saved values
        etProtonCc.setText(prefs.protonCc)
        etMtu.setText(prefs.mtu)
        etSni.setText(prefs.sni)
        swPq.isChecked = !prefs.noPq
        swH2Verify.isChecked = prefs.h2Verify
        etCover.setText(prefs.coverFile)
        etWgConf.setText(prefs.wgConf)
        etWsUri.setText(prefs.wsUri)
        etWsCountry.setText(prefs.wsCountry)
        etWsDomains.setText(prefs.wsDomains)
        swWsSync.isChecked = prefs.wsSync
        spTurnProto.setSelection(turnProtos.indexOf(prefs.turnProto).coerceAtLeast(0))
        etTurnPort.setText(prefs.turnPort)
        etTurnServer.setText(prefs.turnServer)
        etTurnUser.setText(prefs.turnUser)
        etTurnPass.setText(prefs.turnPass)
        etTurnRealm.setText(prefs.turnRealm)
        etTurnSni.setText(prefs.turnSni)
        swTurnSave.isChecked = prefs.turnSave
        spScanProto.setSelection(scanProtos.indexOf(prefs.scanProto).coerceAtLeast(0))
        etScanLimit.setText(prefs.scanLimit)

        activeCoverEt = etCover
        activeWgConfEt = etWgConf

        fun saveFields() {
            prefs.protonCc = etProtonCc.text.toString().trim()
            prefs.mtu = etMtu.text.toString().trim()
            prefs.sni = etSni.text.toString().trim()
            prefs.noPq = !swPq.isChecked
            prefs.h2Verify = swH2Verify.isChecked
            prefs.coverFile = etCover.text.toString().trim()
            prefs.wgConf = etWgConf.text.toString().trim()
            prefs.wsUri = etWsUri.text.toString().trim()
            prefs.wsCountry = etWsCountry.text.toString().trim()
            prefs.wsDomains = etWsDomains.text.toString().trim()
            prefs.wsSync = swWsSync.isChecked
            prefs.turnProto = turnProtos[spTurnProto.selectedItemPosition]
            prefs.turnPort = etTurnPort.text.toString().trim()
            prefs.turnServer = etTurnServer.text.toString().trim()
            prefs.turnUser = etTurnUser.text.toString().trim()
            prefs.turnPass = etTurnPass.text.toString().trim()
            prefs.turnRealm = etTurnRealm.text.toString().trim()
            prefs.turnSni = etTurnSni.text.toString().trim()
            prefs.turnSave = swTurnSave.isChecked
            prefs.scanProto = scanProtos[spScanProto.selectedItemPosition]
            prefs.scanLimit = etScanLimit.text.toString().trim().ifEmpty { "40" }
        }

        v.findViewById<MaterialButton>(R.id.btnSetPickCover).setOnClickListener {
            pickCoverLauncher.launch(arrayOf("*/*"))
        }
        v.findViewById<MaterialButton>(R.id.btnSetPickWgConf).setOnClickListener {
            pickWgConfLauncher.launch(arrayOf("*/*"))
        }
        v.findViewById<MaterialButton>(R.id.btnSetScan).setOnClickListener {
            saveFields()
            runCleanTool("scan ${prefs.scanProto} --limit ${prefs.scanLimit}", "Scanning endpoints...", "Endpoint scan complete.")
        }
        v.findViewById<MaterialButton>(R.id.btnSetRegister).setOnClickListener {
            runCleanTool("register --force", "Registering device...", "Device registered.")
        }
        v.findViewById<MaterialButton>(R.id.btnSetRefresh).setOnClickListener {
            runCleanTool("refresh", "Refreshing profile...", "Profile refreshed.")
        }
        v.findViewById<MaterialButton>(R.id.btnSetRotate).setOnClickListener {
            runCleanTool("rotate-keys", "Rotating keys...", "Keys rotated.")
        }
        v.findViewById<MaterialButton>(R.id.btnSetProtonSync).setOnClickListener {
            runCleanTool("proton sync", "Syncing Proton servers...", "Proton servers synced.")
        }
        v.findViewById<MaterialButton>(R.id.btnSetProtonSelect).setOnClickListener {
            saveFields()
            val cc = prefs.protonCc
            val stack = if (prefs.ipStack == "-6" || prefs.ipStack == "-4") " ${prefs.ipStack}" else ""
            val cmd = if (cc.isNotEmpty()) "proton select $cc$stack" else "proton select$stack"
            runCleanTool(cmd.trim(), "Selecting Proton server...", "Proton server updated.")
        }
        v.findViewById<MaterialButton>(R.id.btnSetProtonLogout).setOnClickListener {
            runCleanTool("proton logout", "Logging out of Proton...", "Proton session cleared.")
        }
        v.findViewById<MaterialButton>(R.id.btnSetReset).setOnClickListener {
            AlertDialog.Builder(this)
                .setTitle("Reset Registration")
                .setMessage("Delete saved WARP device keys and configuration?")
                .setPositiveButton("Reset") { _, _ ->
                    runCleanTool("reset", "Resetting config...", "Device registration reset.")
                }
                .setNegativeButton("Cancel", null)
                .show()
        }
        v.findViewById<MaterialButton>(R.id.btnCloseSettings).setOnClickListener {
            saveFields()
            sheet.dismiss()
        }

        sheet.setOnDismissListener {
            saveFields()
            activeCoverEt = null
            activeWgConfEt = null
        }
        sheet.setContentView(v)
        sheet.show()
    }
}
