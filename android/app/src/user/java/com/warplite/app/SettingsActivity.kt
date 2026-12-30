package com.warplite.app

import android.net.Uri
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
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.button.MaterialButton
import com.google.android.material.materialswitch.MaterialSwitch
import com.google.android.material.snackbar.Snackbar
import com.google.android.material.tabs.TabLayout
import java.io.File
import java.util.concurrent.Executors

class SettingsActivity : AppCompatActivity() {

    private lateinit var prefs: UserPrefs
    private val executor = Executors.newSingleThreadExecutor()
    private val uiHandler = Handler(Looper.getMainLooper())

    private lateinit var rootView: View
    private lateinit var etMtu: EditText
    private lateinit var etSni: EditText
    private lateinit var swPq: MaterialSwitch
    private lateinit var swH2Verify: MaterialSwitch
    private lateinit var etCover: EditText
    private lateinit var spScanProto: Spinner
    private lateinit var etScanLimit: EditText

    private lateinit var tvProtonStatus: TextView
    private lateinit var etProtonUser: EditText
    private lateinit var etProtonPass: EditText
    private lateinit var etProtonTotp: EditText
    private lateinit var etProtonCc: EditText

    private lateinit var etWsUri: EditText
    private lateinit var etWsCountry: EditText
    private lateinit var etWsDomains: EditText
    private lateinit var swWsSync: MaterialSwitch

    private lateinit var spTurnProto: Spinner
    private lateinit var etTurnPort: EditText
    private lateinit var etTurnServer: EditText
    private lateinit var etTurnUser: EditText
    private lateinit var etTurnPass: EditText
    private lateinit var etTurnRealm: EditText
    private lateinit var etTurnSni: EditText
    private lateinit var swTurnSave: MaterialSwitch
    private lateinit var etWgConf: EditText

    private val turnProtos = listOf("default", "udp", "udp4", "udp6", "tcp", "tcp4", "tcp6", "tls", "tls4", "tls6")
    private val scanProtos = listOf("--all", "--h2", "--h3", "--wg")

    private val pickCoverLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            uri?.let {
                copyUriToFilesDir(it, "cover_selected.hex")?.let { name ->
                    etCover.setText(name)
                    prefs.coverFile = name
                }
            }
        }

    private val pickWgConfLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            uri?.let {
                copyUriToFilesDir(it, "custom_wg.conf")?.let { name ->
                    etWgConf.setText(name)
                    prefs.wgConf = name
                }
            }
        }

    private val pickWsDomainsLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            uri?.let {
                copyUriToFilesDir(it, "ws_domains_custom.txt")?.let { name ->
                    etWsDomains.setText(name)
                    prefs.wsDomains = name
                }
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_settings)
        prefs = UserPrefs(this)

        rootView = findViewById(R.id.tabSettings)
        val tabLayout = findViewById<TabLayout>(R.id.tabSettings)
        val panels = listOf<LinearLayout>(
            findViewById(R.id.panelWarp),
            findViewById(R.id.panelProton),
            findViewById(R.id.panelWs),
            findViewById(R.id.panelTurn)
        )

        tabLayout.addOnTabSelectedListener(object : TabLayout.OnTabSelectedListener {
            override fun onTabSelected(tab: TabLayout.Tab) {
                panels.forEachIndexed { idx, p ->
                    p.visibility = if (idx == tab.position) View.VISIBLE else View.GONE
                }
            }
            override fun onTabUnselected(tab: TabLayout.Tab) {}
            override fun onTabReselected(tab: TabLayout.Tab) {}
        })

        // Bind views
        etMtu = findViewById(R.id.etSetMtu)
        etSni = findViewById(R.id.etSetSni)
        swPq = findViewById(R.id.swSetPq)
        swH2Verify = findViewById(R.id.swSetH2Verify)
        etCover = findViewById(R.id.etSetCover)
        spScanProto = findViewById(R.id.spinnerSetScanProto)
        etScanLimit = findViewById(R.id.etSetScanLimit)

        tvProtonStatus = findViewById(R.id.tvProtonStatus)
        etProtonUser = findViewById(R.id.etProtonUser)
        etProtonPass = findViewById(R.id.etProtonPass)
        etProtonTotp = findViewById(R.id.etProtonTotp)
        etProtonCc = findViewById(R.id.etSetProtonCc)

        etWsUri = findViewById(R.id.etSetWsUri)
        etWsCountry = findViewById(R.id.etSetWsCountry)
        etWsDomains = findViewById(R.id.etSetWsDomains)
        swWsSync = findViewById(R.id.swSetWsSync)

        spTurnProto = findViewById(R.id.spinnerSetTurnProto)
        etTurnPort = findViewById(R.id.etSetTurnPort)
        etTurnServer = findViewById(R.id.etSetTurnServer)
        etTurnUser = findViewById(R.id.etSetTurnUser)
        etTurnPass = findViewById(R.id.etSetTurnPass)
        etTurnRealm = findViewById(R.id.etSetTurnRealm)
        etTurnSni = findViewById(R.id.etSetTurnSni)
        swTurnSave = findViewById(R.id.swSetTurnSave)
        etWgConf = findViewById(R.id.etSetWgConf)

        spScanProto.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, scanProtos)
        spTurnProto.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, turnProtos)

        loadFromPrefs()
        refreshProtonStatus()

        findViewById<MaterialButton>(R.id.btnBackSettings).setOnClickListener {
            saveToPrefs()
            finish()
        }
        findViewById<MaterialButton>(R.id.btnSaveSettings).setOnClickListener {
            saveToPrefs()
            finish()
        }

        // WARP tab actions
        findViewById<MaterialButton>(R.id.btnSetPickCover).setOnClickListener {
            pickCoverLauncher.launch(arrayOf("*/*"))
        }
        findViewById<MaterialButton>(R.id.btnSetClearCover).setOnClickListener {
            etCover.setText("")
            prefs.coverFile = ""
        }
        findViewById<MaterialButton>(R.id.btnSetScan).setOnClickListener {
            saveToPrefs()
            runTool("scan ${prefs.scanProto} --limit ${prefs.scanLimit}", "Scanning endpoints...", "Endpoint scan complete.")
        }
        findViewById<MaterialButton>(R.id.btnSetRegister).setOnClickListener {
            runTool("register --force", "Registering WARP device...", "WARP device registered.")
        }
        findViewById<MaterialButton>(R.id.btnSetRefresh).setOnClickListener {
            runTool("refresh", "Refreshing WARP profile...", "WARP profile refreshed.")
        }
        findViewById<MaterialButton>(R.id.btnSetRotate).setOnClickListener {
            runTool("rotate-keys", "Rotating WARP keys...", "WARP keys rotated.")
        }
        findViewById<MaterialButton>(R.id.btnSetReset).setOnClickListener {
            AlertDialog.Builder(this)
                .setTitle("Reset Registration")
                .setMessage("Delete saved WARP device keys and configuration?")
                .setPositiveButton("Reset") { _, _ ->
                    runTool("reset", "Resetting config...", "WARP configuration reset.")
                }
                .setNegativeButton("Cancel", null)
                .show()
        }

        // Proton tab actions
        findViewById<MaterialButton>(R.id.btnProtonLogin).setOnClickListener {
            val u = etProtonUser.text.toString().trim()
            val p = etProtonPass.text.toString()
            val totp = etProtonTotp.text.toString().trim()
            if (u.isEmpty() || p.isEmpty()) {
                Snackbar.make(rootView, "Enter Proton username and password.", Snackbar.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val cmd = buildString {
                append("proton login --user \"").append(escapeArg(u)).append("\"")
                append(" --pass \"").append(escapeArg(p)).append("\"")
                if (totp.isNotEmpty()) append(" --totp \"").append(escapeArg(totp)).append("\"")
            }
            runTool(cmd, "Signing in to Proton VPN...", "Signed in! Now tap Sync Servers.") {
                etProtonPass.setText("")
                etProtonTotp.setText("")
                refreshProtonStatus()
            }
        }
        findViewById<MaterialButton>(R.id.btnSetProtonSync).setOnClickListener {
            runTool("proton sync", "Syncing Proton servers...", "Proton servers synced.") {
                refreshProtonStatus()
            }
        }
        findViewById<MaterialButton>(R.id.btnSetProtonSelect).setOnClickListener {
            saveToPrefs()
            val cc = prefs.protonCc
            val stack = if (prefs.ipStack == "-6" || prefs.ipStack == "-4") " ${prefs.ipStack}" else ""
            val cmd = if (cc.isNotEmpty()) "proton select $cc$stack" else "proton select$stack"
            runTool(cmd.trim(), "Selecting Proton server...", "Proton server updated.")
        }
        findViewById<MaterialButton>(R.id.btnSetProtonLogout).setOnClickListener {
            runTool("proton logout", "Logging out of Proton...", "Proton session cleared.") {
                refreshProtonStatus()
            }
        }

        // WS tab actions
        findViewById<MaterialButton>(R.id.btnWsCountryList).setOnClickListener {
            showWsCountryDialog()
        }
        findViewById<MaterialButton>(R.id.btnSetPickWsDomains).setOnClickListener {
            pickWsDomainsLauncher.launch(arrayOf("*/*"))
        }
        findViewById<MaterialButton>(R.id.btnSetClearWsDomains).setOnClickListener {
            etWsDomains.setText("")
            prefs.wsDomains = ""
        }

        // TURN & .conf tab actions
        findViewById<MaterialButton>(R.id.btnTurnPresetTls).setOnClickListener {
            spTurnProto.setSelection(turnProtos.indexOf("tls"))
            etTurnPort.setText("443")
            if (etTurnServer.text.toString().trim().isEmpty()) etTurnServer.setText("turn.cloudflare.com:443")
        }
        findViewById<MaterialButton>(R.id.btnTurnPresetTcp).setOnClickListener {
            spTurnProto.setSelection(turnProtos.indexOf("tcp"))
            etTurnPort.setText("3478")
            if (etTurnServer.text.toString().trim().isEmpty()) etTurnServer.setText("turn.cloudflare.com:3478")
        }
        findViewById<MaterialButton>(R.id.btnTurnPresetUdp).setOnClickListener {
            spTurnProto.setSelection(turnProtos.indexOf("udp"))
            etTurnPort.setText("3478")
            if (etTurnServer.text.toString().trim().isEmpty()) etTurnServer.setText("turn.cloudflare.com:3478")
        }
        findViewById<MaterialButton>(R.id.btnSetPickWgConf).setOnClickListener {
            pickWgConfLauncher.launch(arrayOf("*/*"))
        }
        findViewById<MaterialButton>(R.id.btnSetClearWgConf).setOnClickListener {
            etWgConf.setText("")
            prefs.wgConf = ""
        }
    }

    override fun onPause() {
        saveToPrefs()
        super.onPause()
    }

    private fun loadFromPrefs() {
        etMtu.setText(prefs.mtu)
        etSni.setText(prefs.sni)
        swPq.isChecked = !prefs.noPq
        swH2Verify.isChecked = prefs.h2Verify
        etCover.setText(prefs.coverFile)
        spScanProto.setSelection(scanProtos.indexOf(prefs.scanProto).coerceAtLeast(0))
        etScanLimit.setText(prefs.scanLimit)

        etProtonCc.setText(prefs.protonCc)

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
        etWgConf.setText(prefs.wgConf)
    }

    private fun saveToPrefs() {
        prefs.mtu = etMtu.text.toString().trim()
        prefs.sni = etSni.text.toString().trim()
        prefs.noPq = !swPq.isChecked
        prefs.h2Verify = swH2Verify.isChecked
        prefs.coverFile = etCover.text.toString().trim()
        prefs.scanProto = scanProtos[spScanProto.selectedItemPosition]
        prefs.scanLimit = etScanLimit.text.toString().trim().ifEmpty { "40" }

        prefs.protonCc = etProtonCc.text.toString().trim()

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
        prefs.wgConf = etWgConf.text.toString().trim()
    }

    private fun refreshProtonStatus() {
        val loggedIn = File(filesDir, "proton.json").exists()
        tvProtonStatus.text = if (loggedIn) "Logged In" else "Not Logged In"
        tvProtonStatus.setTextColor(
            getColor(if (loggedIn) R.color.status_green else R.color.status_dim)
        )
    }

    private fun showWsCountryDialog() {
        val countries = listOf(
            "US - United States" to "us",
            "GB - United Kingdom" to "gb",
            "DE - Germany" to "de",
            "NL - Netherlands" to "nl",
            "FR - France" to "fr",
            "CH - Switzerland" to "ch",
            "SE - Sweden" to "se",
            "FI - Finland" to "fi",
            "PL - Poland" to "pl",
            "CA - Canada" to "ca",
            "SG - Singapore" to "sg",
            "JP - Japan" to "jp",
            "HK - Hong Kong" to "hk",
            "KR - South Korea" to "kr",
            "IN - India" to "in",
            "LV - Latvia" to "lv",
            "RU - Russia" to "ru"
        )
        AlertDialog.Builder(this)
            .setTitle("WS ProxyIP Countries")
            .setItems(countries.map { it.first }.toTypedArray()) { _, which ->
                etWsCountry.setText(countries[which].second)
                prefs.wsCountry = countries[which].second
            }
            .setNegativeButton("Cancel", null)
            .show()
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
            Snackbar.make(rootView, "Imported ${outFile.name}", Snackbar.LENGTH_SHORT).show()
            outFile.name
        } catch (_: Throwable) {
            Snackbar.make(rootView, "Failed to import file.", Snackbar.LENGTH_SHORT).show()
            null
        }
    }

    private fun escapeArg(raw: String): String =
        raw.replace("\\", "\\\\").replace("\"", "\\\"")

    private fun runTool(
        cmd: String,
        pendingMsg: String,
        okMsg: String,
        onSuccess: (() -> Unit)? = null
    ) {
        Snackbar.make(rootView, pendingMsg, Snackbar.LENGTH_SHORT).show()
        executor.execute {
            val res = WarpCore.nativeRunCommand(cmd)
            uiHandler.post {
                if (res.startsWith("ERROR")) {
                    val rawErr = res.removePrefix("ERROR:").trim()
                    val err = if (rawErr.contains("timed out", ignoreCase = true) && cmd.startsWith("proton")) {
                        "Proton API timed out. Connect WARP (H2) on Home first, then try again."
                    } else {
                        rawErr.lines().firstOrNull()?.take(160) ?: "Action failed."
                    }
                    Snackbar.make(rootView, err, Snackbar.LENGTH_LONG).show()
                } else {
                    Snackbar.make(rootView, okMsg, Snackbar.LENGTH_LONG).show()
                    onSuccess?.invoke()
                }
            }
        }
    }
}
