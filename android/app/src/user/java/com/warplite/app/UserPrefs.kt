package com.warplite.app

import android.content.Context

data class VpnMode(
    val id: String,
    val title: String,
    val subtitle: String,
    val badge: String,
    val baseArgs: String,
    val category: String
)

object VpnModes {
    val all = listOf(
        // WARP
        VpnMode("h2", "WARP Fast (HTTP/2)", "Reliable TCP + BoringSSL tunnel", "WARP", "--h2", "WARP"),
        VpnMode("h2_ws", "WARP + Smart WebSocket", "Split-tunnel blocked domains via Worker WS", "SMART", "--h2 --ws", "WARP"),
        VpnMode("h3", "WARP HTTP/3 (QUIC)", "Low-latency MASQUE QUIC tunnel", "QUIC", "--h3", "WARP"),
        VpnMode("wg", "WARP WireGuard 0xC0", "Obfuscated WireGuard framing", "WG", "--wg", "WARP"),
        VpnMode("wg_legacy", "WARP WireGuard Standard", "Standard WireGuard framing", "WG", "--wg-legacy", "WARP"),
        // Stealth Roaming
        VpnMode("roam_h3", "3-Tunnel Stealth (H3 Roam)", "H2 -> Proton -> Direct QUIC migration", "STEALTH", "--h2 --roam --proton --h3", "Stealth Roaming"),
        VpnMode("roam_wg", "3-Tunnel Stealth (WG Roam)", "H2 -> Proton -> Direct WG migration", "STEALTH", "--h2 --roam --proton --wg", "Stealth Roaming"),
        VpnMode("roam_2", "2-Tunnel Roam (H2 -> Proton)", "Handshake via H2, roam to direct Proton", "ROAM", "--h2 --roam --proton", "Stealth Roaming"),
        VpnMode("perm_2", "2-Tunnel Chained (H2 -> Proton)", "Permanent double-hop over H2", "CHAIN", "--h2 --proton", "Stealth Roaming"),
        // Proton & TURN
        VpnMode("proton", "Proton Direct", "Direct Proton WireGuard session", "PROTON", "--proton", "Proton & TURN"),
        VpnMode("proton_turn", "Proton over TURN", "Relay Proton WireGuard via TURN", "TURN", "--proton --turn", "Proton & TURN"),
        // Custom
        VpnMode("wg_conf", "Custom WireGuard (.conf)", "Connect using imported .conf file", "CONF", "--wg-conf", "Custom"),
        VpnMode("wg_conf_turn", "Custom .conf over TURN", "Relay imported .conf via TURN", "TURN", "--wg-conf --turn", "Custom")
    )

    fun byId(id: String): VpnMode = all.firstOrNull { it.id == id } ?: all.first()
}

class UserPrefs(context: Context) {
    private val prefs = context.getSharedPreferences("warp_lite_user", Context.MODE_PRIVATE)

    var modeId: String
        get() = prefs.getString("mode_id", "h2") ?: "h2"
        set(v) = prefs.edit().putString("mode_id", v).apply()

    var ipStack: String
        get() = prefs.getString("ip_stack", "auto") ?: "auto" // auto | -6 | -4
        set(v) = prefs.edit().putString("ip_stack", v).apply()

    var protonCc: String
        get() = prefs.getString("proton_cc", "") ?: ""
        set(v) = prefs.edit().putString("proton_cc", v).apply()

    var mtu: String
        get() = prefs.getString("mtu", "") ?: ""
        set(v) = prefs.edit().putString("mtu", v).apply()

    var noPq: Boolean
        get() = prefs.getBoolean("no_pq", false)
        set(v) = prefs.edit().putBoolean("no_pq", v).apply()

    var h2Verify: Boolean
        get() = prefs.getBoolean("h2_verify", false)
        set(v) = prefs.edit().putBoolean("h2_verify", v).apply()

    var sni: String
        get() = prefs.getString("sni", "") ?: ""
        set(v) = prefs.edit().putString("sni", v).apply()

    var coverFile: String
        get() = prefs.getString("cover_file", "") ?: ""
        set(v) = prefs.edit().putString("cover_file", v).apply()

    var wgConf: String
        get() = prefs.getString("wg_conf", "") ?: ""
        set(v) = prefs.edit().putString("wg_conf", v).apply()

    var wsUri: String
        get() = prefs.getString("ws_uri", "") ?: ""
        set(v) = prefs.edit().putString("ws_uri", v).apply()

    var wsCountry: String
        get() = prefs.getString("ws_country", "") ?: ""
        set(v) = prefs.edit().putString("ws_country", v).apply()

    var wsDomains: String
        get() = prefs.getString("ws_domains", "") ?: ""
        set(v) = prefs.edit().putString("ws_domains", v).apply()

    var wsSync: Boolean
        get() = prefs.getBoolean("ws_sync", false)
        set(v) = prefs.edit().putBoolean("ws_sync", v).apply()

    var turnProto: String
        get() = prefs.getString("turn_proto", "default") ?: "default"
        set(v) = prefs.edit().putString("turn_proto", v).apply()

    var turnServer: String
        get() = prefs.getString("turn_server", "") ?: ""
        set(v) = prefs.edit().putString("turn_server", v).apply()

    var turnPort: String
        get() = prefs.getString("turn_port", "") ?: ""
        set(v) = prefs.edit().putString("turn_port", v).apply()

    var turnUser: String
        get() = prefs.getString("turn_user", "") ?: ""
        set(v) = prefs.edit().putString("turn_user", v).apply()

    var turnPass: String
        get() = prefs.getString("turn_pass", "") ?: ""
        set(v) = prefs.edit().putString("turn_pass", v).apply()

    var turnRealm: String
        get() = prefs.getString("turn_realm", "") ?: ""
        set(v) = prefs.edit().putString("turn_realm", v).apply()

    var turnSni: String
        get() = prefs.getString("turn_sni", "") ?: ""
        set(v) = prefs.edit().putString("turn_sni", v).apply()

    var turnSave: Boolean
        get() = prefs.getBoolean("turn_save", false)
        set(v) = prefs.edit().putBoolean("turn_save", v).apply()

    var scanProto: String
        get() = prefs.getString("scan_proto", "--all") ?: "--all"
        set(v) = prefs.edit().putString("scan_proto", v).apply()

    var scanLimit: String
        get() = prefs.getString("scan_limit", "40") ?: "40"
        set(v) = prefs.edit().putString("scan_limit", v).apply()

    var themeMode: String
        get() = prefs.getString("theme_mode", "light") ?: "light" // light | dark | system
        set(v) = prefs.edit().putString("theme_mode", v).apply()

    fun activeFlagsSummary(): String {
        val tags = mutableListOf<String>()
        tags.add(
            when (ipStack) {
                "-6" -> "IPv6"
                "-4" -> "IPv4"
                else -> "Auto"
            }
        )
        if (noPq) tags.add("No-PQ") else tags.add("PQ")
        mtu.trim().toIntOrNull()?.takeIf { it in 576..9000 }?.let { tags.add("MTU $it") }
        if (coverFile.trim().isNotEmpty()) tags.add("Cover")
        if (h2Verify && VpnModes.byId(modeId).baseArgs.contains("--h2")) tags.add("H2-Verify")
        if (sni.trim().isNotEmpty()) tags.add("SNI")
        return tags.joinToString(" • ")
    }

    companion object {
        fun countryFlag(cc: String?): String {
            val code = cc?.trim()?.uppercase().orEmpty()
            if (code.length != 2 || !code[0].isLetter() || !code[1].isLetter()) return "🌍"
            val first = Character.codePointAt(code, 0) - 'A'.code + 0x1F1E6
            val second = Character.codePointAt(code, 1) - 'A'.code + 0x1F1E6
            return String(Character.toChars(first)) + String(Character.toChars(second))
        }
    }

    fun buildConnectArgs(): String {
        val mode = VpnModes.byId(modeId)
        val parts = mutableListOf<String>()

        for (tok in mode.baseArgs.split(" ")) {
            parts.add(tok)
            when (tok) {
                "--proton" -> protonCc.trim().takeIf { it.isNotEmpty() }?.let { parts.add(it) }
                "--wg-conf" -> wgConf.trim().takeIf { it.isNotEmpty() }?.let { parts.add(it) }
                "--ws" -> wsUri.trim().takeIf { it.isNotEmpty() }?.let { parts.add(it) }
                "--turn" -> turnServer.trim().takeIf { it.isNotEmpty() }?.let { parts.add(it) }
            }
        }

        if (ipStack == "-6" || ipStack == "-4") {
            parts.add(ipStack)
        }

        mtu.trim().toIntOrNull()?.takeIf { it in 576..9000 }?.let {
            parts.add("--mtu"); parts.add(it.toString())
        }
        if (noPq) parts.add("--no-pq")
        if (h2Verify && mode.baseArgs.contains("--h2")) parts.add("--h2-verify")
        sni.trim().takeIf { it.isNotEmpty() }?.let {
            parts.add("--sni"); parts.add(it)
        }
        coverFile.trim().takeIf { it.isNotEmpty() }?.let {
            parts.add("--cover-file"); parts.add(it)
        }

        if (mode.baseArgs.contains("--ws")) {
            wsCountry.trim().takeIf { it.isNotEmpty() }?.let {
                parts.add("--ws-country"); parts.add(it)
            }
            wsDomains.trim().takeIf { it.isNotEmpty() }?.let {
                parts.add("--ws-domains"); parts.add(it)
            }
            if (wsSync) parts.add("--ws-sync")
        }

        if (mode.baseArgs.contains("--turn")) {
            if (turnProto != "default") {
                parts.add("--turn-proto"); parts.add(turnProto)
            }
            turnPort.trim().toIntOrNull()?.takeIf { it in 1..65535 }?.let {
                parts.add("--turn-port"); parts.add(it.toString())
            }
            turnUser.trim().takeIf { it.isNotEmpty() }?.let {
                parts.add("--turn-user"); parts.add(it)
            }
            turnPass.trim().takeIf { it.isNotEmpty() }?.let {
                parts.add("--turn-pass"); parts.add(it)
            }
            turnRealm.trim().takeIf { it.isNotEmpty() }?.let {
                parts.add("--turn-realm"); parts.add(it)
            }
            turnSni.trim().takeIf { it.isNotEmpty() }?.let {
                parts.add("--turn-sni"); parts.add(it)
            }
            if (turnSave) parts.add("--turn-save")
        }

        return parts.joinToString(" ")
    }
}
