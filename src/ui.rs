use crate::cli::{self, ConnectArgs};
use crate::error::Result;
use crate::{config, scan, turn, ws_worker};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

static CLEAN_MODE: AtomicBool = AtomicBool::new(false);

/// Enables or disables Clean End-User Terminal Mode.
/// CLI invocations keep this `false` so all developer/debug logs remain intact.
pub fn set_clean_mode(clean: bool) {
    CLEAN_MODE.store(clean, Ordering::Relaxed);
}

/// Returns `true` when running inside the Clean End-User Menu without verbose logging.
pub fn is_clean_mode() -> bool {
    CLEAN_MODE.load(Ordering::Relaxed)
}

const C_RESET: &str = "\x1b[0m";
const C_BOLD: &str = "\x1b[1m";
const C_DIM: &str = "\x1b[2m";
const C_CYAN: &str = "\x1b[36m";
const C_GREEN: &str = "\x1b[32m";
const C_YELLOW: &str = "\x1b[33m";
const C_RED: &str = "\x1b[31m";
const C_BLUE: &str = "\x1b[34m";

/// Enables ANSI escape sequence rendering on Windows consoles (no-op on Unix).
pub fn enable_ansi_colors() {
    #[cfg(windows)]
    {
        const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
        const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetStdHandle(nStdHandle: u32) -> *mut core::ffi::c_void;
            fn GetConsoleMode(hConsoleHandle: *mut core::ffi::c_void, lpMode: *mut u32) -> i32;
            fn SetConsoleMode(hConsoleHandle: *mut core::ffi::c_void, dwMode: u32) -> i32;
        }
        unsafe {
            let handle = GetStdHandle(STD_OUTPUT_HANDLE);
            if !handle.is_null() && handle != (-1isize as *mut core::ffi::c_void) {
                let mut mode: u32 = 0;
                if GetConsoleMode(handle, &mut mode) != 0 {
                    let _ = SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpStackPref {
    Auto,
    Ipv4,
    Ipv6,
}

impl IpStackPref {
    fn label(&self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::Ipv4 => "IPv4 (-4)",
            Self::Ipv6 => "IPv6 (-6)",
        }
    }
}

#[derive(Debug, Clone)]
pub struct UiSettings {
    pub ip_stack: IpStackPref,
    pub h2_verify: bool,
    pub no_pq: bool,
    pub verbose_logs: bool,
    pub sni: Option<String>,
    pub mtu: Option<u16>,
    pub cover_file: Option<String>,
    pub ws_domains: Option<String>,
    pub scan_limit: usize,
}

impl Default for UiSettings {
    fn default() -> Self {
        Self {
            ip_stack: IpStackPref::Auto,
            h2_verify: false,
            no_pq: false,
            verbose_logs: false,
            sni: None,
            mtu: None,
            cover_file: None,
            ws_domains: None,
            scan_limit: 60,
        }
    }
}

impl UiSettings {
    pub fn apply_to(&self, args: &mut ConnectArgs) {
        args.ipv4 = matches!(self.ip_stack, IpStackPref::Ipv4);
        args.ipv6 = matches!(self.ip_stack, IpStackPref::Ipv6);
        args.h2_verify = self.h2_verify;
        args.no_pq = self.no_pq;
        args.sni = self.sni.clone();
        args.mtu = self.mtu;
        args.cover_file = self.cover_file.clone();
        if args.ws {
            args.ws_domains = self.ws_domains.clone();
        }
    }
}

struct WorkspaceStatus {
    warp_ready: bool,
    h2_count: usize,
    h3_count: usize,
    wg_count: usize,
    ws_saved: bool,
    proton_ready: bool,
    turn_saved: bool,
}

fn probe_workspace_status(config_path: &str) -> WorkspaceStatus {
    let warp_ready = Path::new(config_path).exists();
    let (h2_count, h3_count, wg_count) = scan::scanned_endpoint_list(false, false, false, false)
        .map(|v| v.len())
        .ok()
        .map(|h2| {
            let h3 = scan::scanned_endpoint_list(true, false, false, false)
                .map(|v| v.len())
                .unwrap_or(0);
            let wg = scan::scanned_endpoint_list(false, false, false, true)
                .map(|v| v.len())
                .unwrap_or(0);
            (h2, h3, wg)
        })
        .unwrap_or((0, 0, 0));
    let ws_saved = Path::new(ws_worker::WS_CONFIG_PATH).exists();
    let proton_ready = Path::new("proton.json").exists();
    let turn_saved = Path::new(turn::TURN_CONFIG_PATH).exists();
    WorkspaceStatus {
        warp_ready,
        h2_count,
        h3_count,
        wg_count,
        ws_saved,
        proton_ready,
        turn_saved,
    }
}

fn clear_screen() {
    print!("\x1b[2J\x1b[H");
    let _ = io::stdout().flush();
}

fn prompt(label: &str) -> Result<String> {
    print!("{C_CYAN}{label}{C_RESET}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn pause_enter() {
    let _ = prompt("\nPress Enter to return to menu...");
}

fn prompt_ip_stack(default_pref: &IpStackPref) -> Result<IpStackPref> {
    let def_hint = match default_pref {
        IpStackPref::Auto => "auto",
        IpStackPref::Ipv4 => "4",
        IpStackPref::Ipv6 => "6",
    };
    let ans = prompt(&format!(
        "  IP Stack [-4 IPv4 | -6 IPv6 | auto] (Enter={def_hint}): "
    ))?;
    Ok(match ans.trim().to_ascii_lowercase().as_str() {
        "4" | "-4" | "ipv4" => IpStackPref::Ipv4,
        "6" | "-6" | "ipv6" => IpStackPref::Ipv6,
        "auto" | "a" => IpStackPref::Auto,
        "" => default_pref.clone(),
        _ => default_pref.clone(),
    })
}

fn print_banner(config_path: &str, settings: &UiSettings) {
    let st = probe_workspace_status(config_path);
    let badge = |ok: bool, yes: &str, no: &str| -> String {
        if ok {
            format!("{C_GREEN}{yes}{C_RESET}")
        } else {
            format!("{C_YELLOW}{no}{C_RESET}")
        }
    };
    let ep_ok = st.h2_count > 0 || st.h3_count > 0 || st.wg_count > 0;
    let ep_text = if ep_ok {
        format!("H2:{} H3:{} WG:{}", st.h2_count, st.h3_count, st.wg_count)
    } else {
        "Run Scan".to_string()
    };

    println!(
        "{C_CYAN}{C_BOLD}╭──────────────────────────────────────────────────────────────────────────╮{C_RESET}"
    );
    println!(
        "{C_CYAN}{C_BOLD}│{C_RESET}  {C_BOLD}warp-lite v{}{C_RESET}  {C_DIM}•  Interactive Terminal Menu{C_RESET}                           {C_CYAN}{C_BOLD}│{C_RESET}",
        env!("CARGO_PKG_VERSION")
    );
    println!(
        "{C_CYAN}{C_BOLD}╰──────────────────────────────────────────────────────────────────────────╯{C_RESET}"
    );
    println!(
        "  WARP: {} │ Endpoints: {} │ WS: {} │ Proton: {} │ TURN: {}",
        badge(st.warp_ready, "Ready", "Unregistered"),
        badge(ep_ok, &ep_text, &ep_text),
        badge(st.ws_saved, "Saved", "None"),
        badge(st.proton_ready, "Ready", "None"),
        badge(st.turn_saved, "Saved", "None"),
    );
    println!(
        "  {C_DIM}Defaults: Stack={} • MTU={} • PQ={} • H2-Verify={} • Logs={}{C_RESET}\n",
        settings.ip_stack.label(),
        settings
            .mtu
            .map(|m| m.to_string())
            .unwrap_or_else(|| "1280".into()),
        if settings.no_pq { "OFF" } else { "ON" },
        if settings.h2_verify { "ON" } else { "OFF" },
        if settings.verbose_logs { "Full" } else { "Clean" },
    );
}

fn print_connect_box(mode_label: &str, stack: &IpStackPref) {
    println!(
        "\n{C_GREEN}{C_BOLD}╭──────────────────────────────────────────────────────────────────────────╮{C_RESET}"
    );
    println!("{C_GREEN}{C_BOLD}│{C_RESET}  {C_GREEN}●{C_RESET} {C_BOLD}Starting:{C_RESET} {mode_label}");
    println!(
        "{C_GREEN}{C_BOLD}│{C_RESET}  {C_DIM}Stack: {}  •  Press Ctrl+C to disconnect & clean up{C_RESET}",
        stack.label()
    );
    println!(
        "{C_GREEN}{C_BOLD}╰──────────────────────────────────────────────────────────────────────────╯{C_RESET}\n"
    );
}

async fn launch_connect(
    mode_label: &str,
    mut args: ConnectArgs,
    settings: &UiSettings,
    override_stack: Option<IpStackPref>,
) {
    let mut effective = settings.clone();
    if let Some(st) = override_stack {
        effective.ip_stack = st;
    }
    effective.apply_to(&mut args);
    set_clean_mode(!effective.verbose_logs);
    if !effective.verbose_logs {
        print_connect_box(mode_label, &effective.ip_stack);
    }
    let res = crate::run_connect(args).await;
    set_clean_mode(false);
    match res {
        Ok(()) => println!("\n{C_GREEN}✓ Disconnected cleanly.{C_RESET}"),
        Err(e) => {
            eprintln!("\n{C_RED}✗ Error:{C_RESET} {e:#}");
            #[cfg(windows)]
            {
                let msg = format!("{e:#}");
                if msg.contains("Access is denied")
                    || msg.contains("os error 5")
                    || msg.contains("TUN")
                {
                    eprintln!(
                        "{C_YELLOW}Tip: Run warp-lite as Administrator for TUN & routing.{C_RESET}"
                    );
                }
            }
        }
    }
    pause_enter();
}

/// Runs the Interactive Terminal Menu (`warp-lite` with no args or `warp-lite menu`).
pub async fn run_interactive_menu(config_path: &str) -> Result<()> {
    enable_ansi_colors();
    let mut settings = UiSettings::default();

    loop {
        clear_screen();
        print_banner(config_path, &settings);

        println!("  {C_BOLD}{C_BLUE}[WARP Connect]{C_RESET}");
        println!("   {C_BOLD} 1){C_RESET} WARP HTTP/2             {C_DIM}(--h2)            HTTP/2 over TCP + BoringSSL to WARP{C_RESET}");
        println!("   {C_BOLD} 2){C_RESET} WARP H2 + Worker WS     {C_DIM}(--h2 --ws)       Route matching domains via Worker WebSocket{C_RESET}");
        println!("   {C_BOLD} 3){C_RESET} WARP HTTP/3             {C_DIM}(--h3)            MASQUE HTTP/3 (QUIC) to WARP{C_RESET}");
        println!("   {C_BOLD} 4){C_RESET} WARP WireGuard 0xC0     {C_DIM}(--wg)            WireGuard with WARP 0xC0 obfuscated framing{C_RESET}");
        println!("   {C_BOLD} 5){C_RESET} WARP WireGuard Legacy   {C_DIM}(--wg-legacy)     Standard WireGuard framing (0x01..0x04){C_RESET}");
        println!("   {C_BOLD} 6){C_RESET} Custom WireGuard .conf  {C_DIM}(--wg-conf)       WireGuard with a standard .conf file{C_RESET}");
        println!();
        println!("  {C_BOLD}{C_BLUE}[Proton / Chained / TURN]{C_RESET}");
        println!("   {C_BOLD} 7){C_RESET} Proton Direct           {C_DIM}(--proton)        Direct Proton VPN WireGuard session{C_RESET}");
        println!("   {C_BOLD} 8){C_RESET} 2-Tunnel Permanent      {C_DIM}(--h2 --proton)   Permanent chained mode (H2 -> Proton){C_RESET}");
        println!("   {C_BOLD} 9){C_RESET} 2-Tunnel Roam           {C_DIM}(--h2 --roam)     Chained mode with migration/roaming (H2 -> Proton){C_RESET}");
        println!("   {C_BOLD}10){C_RESET} 3-Tunnel H3 Roam        {C_DIM}(--roam --h3)     3-Tunnel roaming (H2 -> Proton -> WARP H3){C_RESET}");
        println!("   {C_BOLD}11){C_RESET} 3-Tunnel WG Roam        {C_DIM}(--roam --wg)     3-Tunnel roaming (H2 -> Proton -> WARP WG 0xC0){C_RESET}");
        println!("   {C_BOLD}12){C_RESET} Proton over TURN        {C_DIM}(--proton --turn) Relay Proton WireGuard via TURN{C_RESET}");
        println!("   {C_BOLD}13){C_RESET} Custom .conf over TURN  {C_DIM}(--wg-conf --turn)Relay standard .conf WireGuard via TURN{C_RESET}");
        println!();
        println!("  {C_BOLD}{C_BLUE}[Tools & Management]{C_RESET}");
        println!("   {C_BOLD}14){C_RESET} Scan Endpoints          {C_DIM}(scan)            Scan Cloudflare Anycast endpoints (--all/--h2/--h3/--wg){C_RESET}");
        println!("   {C_BOLD}15){C_RESET} Accounts & Setup        {C_DIM}(setup)           WARP, Proton, TURN, WS & Connection Settings{C_RESET}");
        println!("   {C_BOLD}16){C_RESET} Check Exit IP & Trace   {C_DIM}(trace)           Inspect exit IP, country & Cloudflare colo{C_RESET}");
        println!("   {C_BOLD} 0){C_RESET} Exit");
        println!();

        let choice = prompt("Select an option [0-16]: ")?;
        match choice.as_str() {
            "0" | "q" | "exit" => return Ok(()),
            "1" => {
                let stack = prompt_ip_stack(&settings.ip_stack)?;
                let mut args = ConnectArgs::default();
                args.h2 = true;
                launch_connect("WARP HTTP/2 (--h2)", args, &settings, Some(stack)).await;
            }
            "2" => handle_ws_connect_wizard(&settings).await?,
            "3" => {
                let stack = prompt_ip_stack(&settings.ip_stack)?;
                let mut args = ConnectArgs::default();
                args.h3 = true;
                launch_connect("WARP HTTP/3 (--h3)", args, &settings, Some(stack)).await;
            }
            "4" => {
                let stack = prompt_ip_stack(&settings.ip_stack)?;
                let mut args = ConnectArgs::default();
                args.wg = true;
                launch_connect("WARP WireGuard 0xC0 (--wg)", args, &settings, Some(stack)).await;
            }
            "5" => {
                let stack = prompt_ip_stack(&settings.ip_stack)?;
                let mut args = ConnectArgs::default();
                args.wg_legacy = true;
                launch_connect(
                    "WARP WireGuard Legacy (--wg-legacy)",
                    args,
                    &settings,
                    Some(stack),
                )
                .await;
            }
            "6" => {
                let path = prompt("  WireGuard .conf path (--wg-conf): ")?;
                if !path.is_empty() {
                    let stack = prompt_ip_stack(&settings.ip_stack)?;
                    let mut args = ConnectArgs::default();
                    args.wg_conf = Some(path.clone());
                    launch_connect(
                        &format!("Custom WireGuard ({path})"),
                        args,
                        &settings,
                        Some(stack),
                    )
                    .await;
                }
            }
            "7" | "8" | "9" | "10" | "11" => {
                let stack = prompt_ip_stack(&settings.ip_stack)?;
                let cc = prompt("  Proton country code (--proton [CC], Enter=saved/random): ")?;
                let mut args = ConnectArgs::default();
                args.proton = true;
                if !cc.is_empty() {
                    args.proton_country = Some(cc);
                }
                let label = match choice.as_str() {
                    "7" => "Proton Direct (--proton)",
                    "8" => {
                        args.h2 = true;
                        "2-Tunnel Permanent (H2 -> Proton)"
                    }
                    "9" => {
                        args.h2 = true;
                        args.roam = true;
                        "2-Tunnel Roam (H2 -> Proton)"
                    }
                    "10" => {
                        args.h2 = true;
                        args.roam = true;
                        args.h3 = true;
                        "3-Tunnel H3 Roam (H2 -> Proton -> H3)"
                    }
                    _ => {
                        args.h2 = true;
                        args.roam = true;
                        args.wg = true;
                        "3-Tunnel WG Roam (H2 -> Proton -> WG)"
                    }
                };
                launch_connect(label, args, &settings, Some(stack)).await;
            }
            "12" => handle_turn_connect_wizard(&settings, false).await?,
            "13" => handle_turn_connect_wizard(&settings, true).await?,
            "14" => handle_scan_menu(config_path, &mut settings).await?,
            "15" => handle_accounts_and_setup_menu(config_path, &mut settings).await?,
            "16" => handle_trace_check().await,
            _ => {}
        }
    }
}

async fn handle_trace_check() {
    use boring::ssl::{SslConnector, SslMethod};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    println!();
    println!("  Checking Cloudflare Trace (https://cloudflare.com/cdn-cgi/trace) ...");
    let res: Result<String> = async {
        let addr = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::net::lookup_host(("cloudflare.com", 443u16)),
        )
        .await
        .map_err(|_| crate::anyhow!("DNS lookup timed out"))??
        .next()
        .ok_or_else(|| crate::anyhow!("no addresses resolved"))?;

        let tcp = tokio::time::timeout(std::time::Duration::from_secs(5), TcpStream::connect(addr))
            .await
            .map_err(|_| crate::anyhow!("TCP connect timed out"))??;

        let mut builder = SslConnector::builder(SslMethod::tls())?;
        crate::register::load_system_root_certs(&mut builder);
        #[cfg(not(windows))]
        let _ = builder.set_default_verify_paths();
        let ssl_cfg = builder.build().configure()?;
        let mut tls = tokio::time::timeout(
            std::time::Duration::from_secs(6),
            tokio_boring::connect(ssl_cfg, "cloudflare.com", tcp),
        )
        .await
        .map_err(|_| crate::anyhow!("TLS handshake timed out"))??;

        tls.write_all(
            b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: cloudflare.com\r\nUser-Agent: warp-lite\r\nConnection: close\r\n\r\n",
        )
        .await?;
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), tls.read_to_end(&mut buf)).await;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }
    .await;

    match res {
        Ok(raw) => {
            let body = raw.split("\r\n\r\n").nth(1).unwrap_or(&raw);
            let mut ip = "-";
            let mut loc = "-";
            let mut colo = "-";
            let mut warp = "-";
            for line in body.lines() {
                if let Some(v) = line.strip_prefix("ip=") { ip = v.trim(); }
                else if let Some(v) = line.strip_prefix("loc=") { loc = v.trim(); }
                else if let Some(v) = line.strip_prefix("colo=") { colo = v.trim(); }
                else if let Some(v) = line.strip_prefix("warp=") { warp = v.trim(); }
            }
            println!("  {C_GREEN}IP:{C_RESET} {ip}  |  {C_CYAN}Country:{C_RESET} {loc}  |  {C_CYAN}Colo:{C_RESET} {colo}  |  {C_CYAN}WARP:{C_RESET} {warp}");
        }
        Err(err) => println!("  {C_RED}Trace failed:{C_RESET} {err:#}"),
    }
    let _ = prompt("  Press Enter to continue ...");
}

async fn handle_ws_connect_wizard(settings: &UiSettings) -> Result<()> {
    let ws_path = Path::new(ws_worker::WS_CONFIG_PATH);
    let mut uri_override = None;
    if !ws_path.exists() {
        println!(
            "\n  {C_YELLOW}No saved {} found.{C_RESET}",
            ws_worker::WS_CONFIG_PATH
        );
        let uri = prompt("  Enter Worker URI (vless:// or trojan://): ")?;
        if uri.is_empty() {
            return Ok(());
        }
        uri_override = Some(uri);
    }

    let stack = prompt_ip_stack(&settings.ip_stack)?;
    let cc = prompt("  Country ProxyIP (--ws-country <CODE|list>, Enter=default): ")?;
    if cc.eq_ignore_ascii_case("list") {
        ws_worker::print_ws_countries();
        let cc2 = prompt("  Country ProxyIP (--ws-country <CODE>, Enter=default): ")?;
        let mut args = ConnectArgs::default();
        args.h2 = true;
        args.ws = true;
        args.ws_uri = uri_override;
        if !cc2.is_empty() {
            args.ws_country = Some(cc2);
        }
        launch_connect("WARP H2 + Worker WS (--ws)", args, settings, Some(stack)).await;
        return Ok(());
    }

    let mut args = ConnectArgs::default();
    args.h2 = true;
    args.ws = true;
    args.ws_uri = uri_override;
    if !cc.is_empty() {
        args.ws_country = Some(cc.clone());
    }
    let label = if cc.is_empty() {
        "WARP H2 + Worker WS (Default Resolver)".to_string()
    } else {
        format!("WARP H2 + Worker WS (--ws-country {cc})")
    };
    launch_connect(&label, args, settings, Some(stack)).await;
    Ok(())
}

async fn handle_turn_connect_wizard(settings: &UiSettings, custom_conf: bool) -> Result<()> {
    let mut args = ConnectArgs::default();
    args.turn = true;

    let target_label = if custom_conf {
        let path = prompt("  WireGuard .conf path (--wg-conf): ")?;
        if path.is_empty() {
            return Ok(());
        }
        args.wg_conf = Some(path.clone());
        format!("Custom .conf ({path}) over TURN")
    } else {
        let cc = prompt("  Proton country code (--proton [CC], Enter=saved/random): ")?;
        args.proton = true;
        if !cc.is_empty() {
            args.proton_country = Some(cc.clone());
        }
        if cc.is_empty() {
            "Proton over TURN".to_string()
        } else {
            format!("Proton ({cc}) over TURN")
        }
    };

    if !Path::new(turn::TURN_CONFIG_PATH).exists() {
        println!(
            "\n  {C_YELLOW}No saved {} found — configure TURN credentials:{C_RESET}",
            turn::TURN_CONFIG_PATH
        );
        if !prompt_and_save_turn_config(false)? {
            return Ok(());
        }
    }

    println!("\n  {C_BOLD}TURN Transport (--turn-proto / --turn-port):{C_RESET}");
    println!("   1) Quick TLS  :443   (low ping, IPv6 preferred)");
    println!("   2) Quick TCP  :3478  (0% loss, IPv6 preferred)");
    println!("   3) Quick UDP  :443   (high throughput, IPv4 preferred)");
    println!("   4) Quick UDP  :3478  (high throughput, IPv4 preferred)");
    println!("   5) Custom (--turn-server / --turn-proto / --turn-port / --turn-sni)");
    println!("   6) Use saved turn.json defaults");
    let t_choice = prompt("  Select TURN transport [1-6] (Enter=1): ")?;
    match t_choice.as_str() {
        "" | "1" => {
            args.turn_proto = Some(turn::TurnProto::Tls);
            args.turn_port = Some(443);
        }
        "2" => {
            args.turn_proto = Some(turn::TurnProto::Tcp);
            args.turn_port = Some(3478);
        }
        "3" => {
            args.turn_proto = Some(turn::TurnProto::Udp);
            args.turn_port = Some(443);
        }
        "4" => {
            args.turn_proto = Some(turn::TurnProto::Udp);
            args.turn_port = Some(3478);
        }
        "5" => {
            let srv = prompt("  --turn-server (Enter=keep saved): ")?;
            if !srv.is_empty() {
                args.turn_server = Some(srv);
            }
            let proto = prompt(
                "  --turn-proto [udp|udp4|udp6|tcp|tcp4|tcp6|tls|tls4|tls6] (Enter=saved): ",
            )?;
            if !proto.is_empty() {
                args.turn_proto = Some(turn::TurnProto::parse(&proto)?);
            }
            let port_s = prompt("  --turn-port (Enter=auto): ")?;
            if !port_s.is_empty() {
                let p: u16 = port_s.parse()?;
                args.turn_port = Some(p);
            }
            let sni = prompt("  --turn-sni (Enter=default): ")?;
            if !sni.is_empty() {
                args.turn_sni = Some(sni);
            }
        }
        _ => {}
    }

    launch_connect(&target_label, args, settings, None).await;
    Ok(())
}

fn prompt_and_save_turn_config(allow_keep_existing: bool) -> Result<bool> {
    let existing = if allow_keep_existing {
        turn::TurnConfig::load_from_file(Path::new(turn::TURN_CONFIG_PATH)).ok()
    } else {
        None
    };

    let def_srv = existing
        .as_ref()
        .map(|c| c.server.as_str())
        .unwrap_or("turn.cloudflare.com:443");
    let server = prompt(&format!("  TURN server [HOST:PORT] (Enter={def_srv}): "))?;
    let server = if server.is_empty() {
        def_srv.to_string()
    } else {
        server
    };

    let def_proto = existing
        .as_ref()
        .map(|c| c.proto.label())
        .unwrap_or("tls");
    let proto_in = prompt(&format!(
        "  --turn-proto [udp|udp4|udp6|tcp|tcp4|tcp6|tls|tls4|tls6] (Enter={def_proto}): "
    ))?;
    let proto = if proto_in.is_empty() {
        turn::TurnProto::parse(def_proto)?
    } else {
        turn::TurnProto::parse(&proto_in)?
    };

    let user = prompt("  --turn-user (Enter=keep/empty): ")?;
    let username = if user.is_empty() {
        existing.as_ref().map(|c| c.username.clone()).unwrap_or_default()
    } else {
        user
    };
    let pass = prompt("  --turn-pass (Enter=keep/empty): ")?;
    let password = if pass.is_empty() {
        existing.as_ref().map(|c| c.password.clone()).unwrap_or_default()
    } else {
        pass
    };
    if username.is_empty() || password.is_empty() {
        println!("  {C_YELLOW}TURN username and password are required to save turn.json.{C_RESET}");
        return Ok(false);
    }

    let realm_in = prompt("  --turn-realm (optional, Enter=none): ")?;
    let realm = if realm_in.is_empty() {
        existing.as_ref().and_then(|c| c.realm.clone())
    } else {
        Some(realm_in)
    };
    let sni_in = prompt("  --turn-sni (optional, Enter=default): ")?;
    let sni = if sni_in.is_empty() {
        existing.as_ref().and_then(|c| c.sni.clone())
    } else {
        Some(sni_in)
    };

    let cfg = turn::TurnConfig {
        server,
        sni,
        username,
        password,
        realm,
        proto,
    };
    cfg.save(Path::new(turn::TURN_CONFIG_PATH))?;
    println!(
        "  {C_GREEN}✓ Saved TURN configuration to {}.{C_RESET}",
        turn::TURN_CONFIG_PATH
    );
    Ok(true)
}

async fn handle_scan_menu(config_path: &str, settings: &mut UiSettings) -> Result<()> {
    loop {
        clear_screen();
        println!("{C_CYAN}{C_BOLD}── Scan Cloudflare Anycast Endpoints (scan) ──{C_RESET}\n");
        println!("  Current candidate limit (--limit): {}\n", settings.scan_limit);
        println!("   1) Scan All Protocols       (scan --all --limit {})", settings.scan_limit);
        println!("   2) Scan H2/TLS Only         (scan --h2  --limit {})", settings.scan_limit);
        println!("   3) Scan QUIC/H3 Only        (scan --h3  --limit {}: via in-RAM H2 tunnel)", settings.scan_limit);
        println!("   4) Scan WireGuard 0xC0 Only (scan --wg  --limit {})", settings.scan_limit);
        println!("   5) Set Candidate Limit      (--limit <N>)");
        println!("   0) Back\n");

        let choice = prompt("Select [0-5]: ")?;
        if choice == "0" || choice.is_empty() {
            return Ok(());
        }
        if choice == "5" {
            let lim = prompt("  Enter candidate limit per protocol (e.g. 20, 60, 120): ")?;
            if let Ok(n) = lim.parse::<usize>() {
                if n > 0 {
                    settings.scan_limit = n;
                }
            }
            continue;
        }
        let proto = match choice.as_str() {
            "1" => scan::ScanProto::All,
            "2" => scan::ScanProto::H2,
            "3" => scan::ScanProto::H3,
            "4" => scan::ScanProto::Wg,
            _ => continue,
        };
        println!();
        let sargs = scan::ScanArgs {
            proto,
            limit: Some(settings.scan_limit),
            timeout_ms: 2500,
        };
        if let Err(e) = scan::run_scan(config_path, sargs).await {
            eprintln!("{C_RED}✗ Scan failed:{C_RESET} {e:#}");
        }
        pause_enter();
    }
}

async fn handle_accounts_and_setup_menu(
    config_path: &str,
    settings: &mut UiSettings,
) -> Result<()> {
    loop {
        clear_screen();
        println!("{C_CYAN}{C_BOLD}── Accounts, Credentials & Connection Settings ──{C_RESET}\n");

        println!("  {C_BOLD}{C_BLUE}[WARP Device (config.json)]{C_RESET}");
        println!("   1) Register (--force)             2) Refresh (GET /v0/reg/{{id}})");
        println!("   3) Rotate Keys (PATCH /v0/reg)    4) Reset (delete registration & config.json)");
        println!();
        println!("  {C_BOLD}{C_BLUE}[Proton VPN Session]{C_RESET}");
        println!("   5) Proton Login                   6) Proton Sync Servers");
        println!("   7) Proton Select [CC] [-4|-6]     8) Proton Logout");
        println!();
        println!("  {C_BOLD}{C_BLUE}[TURN & Worker WS Config]{C_RESET}");
        println!("   9) Configure TURN (turn.json)    10) Set Worker WS URI (ws.json)");
        println!("  11) Set WS Domains (--ws-domains) 12) Sync WS Domains (--ws-sync)");
        println!();
        println!("  {C_BOLD}{C_BLUE}[Connection Defaults]{C_RESET}");
        println!(
            "  13) IP Stack: {:<18} 14) H2 Stability Verify (--h2-verify): {}",
            settings.ip_stack.label(),
            if settings.h2_verify { "ON" } else { "OFF" }
        );
        println!(
            "  15) Post-Quantum TLS: {:<10} 16) Custom SNI (--sni): {}",
            if settings.no_pq { "OFF (--no-pq)" } else { "ON" },
            settings.sni.as_deref().unwrap_or("default")
        );
        println!(
            "  17) TUN MTU (--mtu): {:<11} 18) Cover File (--cover-file): {}",
            settings
                .mtu
                .map(|m| m.to_string())
                .unwrap_or_else(|| "1280".into()),
            settings.cover_file.as_deref().unwrap_or("none")
        );
        println!(
            "  19) Verbose Dev Logs: {}",
            if settings.verbose_logs {
                "ON (Full debug)"
            } else {
                "OFF (Clean UI)"
            }
        );
        println!("   0) Back\n");

        let choice = prompt("Select [0-19]: ")?;
        match choice.as_str() {
            "0" | "" => return Ok(()),
            "1" => {
                if let Err(e) = cli::register_device(config_path, true).await {
                    eprintln!("{C_RED}✗{C_RESET} {e:#}");
                }
                pause_enter();
            }
            "2" => {
                if let Err(e) = cli::refresh_config(config_path).await {
                    eprintln!("{C_RED}✗{C_RESET} {e:#}");
                }
                pause_enter();
            }
            "3" => {
                if let Err(e) = cli::rotate_keys(config_path).await {
                    eprintln!("{C_RED}✗{C_RESET} {e:#}");
                }
                pause_enter();
            }
            "4" => {
                let confirm = prompt("Delete WARP registration & config.json? Type YES: ")?;
                if confirm == "YES" {
                    if let Err(e) = cli::reset_config(config_path).await {
                        eprintln!("{C_RED}✗{C_RESET} {e:#}");
                    }
                    pause_enter();
                }
            }
            "5" => {
                if let Err(e) = crate::providers::proton::run_proton_login().await {
                    eprintln!("{C_RED}✗{C_RESET} {e:#}");
                }
                pause_enter();
            }
            "6" => {
                if let Err(e) = crate::providers::proton::run_proton_sync().await {
                    eprintln!("{C_RED}✗{C_RESET} {e:#}");
                }
                pause_enter();
            }
            "7" => {
                let cc = prompt("Country code (empty=random): ")?;
                let fam = prompt("Family [auto|4|6] (default auto): ")?;
                let pref = match fam.as_str() {
                    "4" => Some(false),
                    "6" => Some(true),
                    _ => None,
                };
                if let Err(e) = crate::providers::proton::run_proton_select(
                    if cc.is_empty() { None } else { Some(cc.as_str()) },
                    pref,
                )
                .await
                {
                    eprintln!("{C_RED}✗{C_RESET} {e:#}");
                }
                pause_enter();
            }
            "8" => {
                if let Err(e) = crate::providers::proton::run_proton_logout().await {
                    eprintln!("{C_RED}✗{C_RESET} {e:#}");
                }
                pause_enter();
            }
            "9" => {
                if let Err(e) = prompt_and_save_turn_config(true) {
                    eprintln!("{C_RED}✗{C_RESET} {e:#}");
                }
                pause_enter();
            }
            "10" => {
                let uri = prompt("Enter vless:// or trojan:// Worker URI: ")?;
                if !uri.is_empty() {
                    if let Err(e) = ws_worker::save_ws_uri(Path::new(ws_worker::WS_CONFIG_PATH), &uri)
                    {
                        eprintln!("{C_RED}✗{C_RESET} {e:#}");
                    } else {
                        println!("{C_GREEN}✓ Saved Worker URI to {}.{C_RESET}", ws_worker::WS_CONFIG_PATH);
                    }
                    pause_enter();
                }
            }
            "11" => {
                let p = prompt("Custom --ws-domains path (empty=default ws_domains.txt): ")?;
                settings.ws_domains = if p.is_empty() { None } else { Some(p) };
            }
            "12" => {
                if let Err(e) = ws_worker::DomainMatcher::load_or_sync_default(
                    Path::new(ws_worker::DEFAULT_WS_DOMAINS_PATH),
                    true,
                )
                .await
                {
                    eprintln!("{C_RED}✗{C_RESET} {e:#}");
                } else {
                    println!("{C_GREEN}✓ Synced ws_domains.txt from doctor-dns.{C_RESET}");
                }
                pause_enter();
            }
            "13" => {
                settings.ip_stack = match settings.ip_stack {
                    IpStackPref::Auto => IpStackPref::Ipv6,
                    IpStackPref::Ipv6 => IpStackPref::Ipv4,
                    IpStackPref::Ipv4 => IpStackPref::Auto,
                };
            }
            "14" => settings.h2_verify = !settings.h2_verify,
            "15" => settings.no_pq = !settings.no_pq,
            "16" => {
                let sni = prompt("Custom TLS SNI (empty=clear/default): ")?;
                settings.sni = if sni.is_empty() { None } else { Some(sni) };
            }
            "17" => {
                let mtu = prompt("Custom MTU 576..=9000 (empty=default 1280): ")?;
                if mtu.is_empty() {
                    settings.mtu = None;
                } else if let Ok(m) = mtu.parse::<u16>() {
                    if (576..=9000).contains(&m) {
                        settings.mtu = Some(m);
                    }
                }
            }
            "18" => {
                let p = prompt("Cover file path (--cover-file, empty to clear): ")?;
                settings.cover_file = if p.is_empty() { None } else { Some(p) };
            }
            "19" => settings.verbose_logs = !settings.verbose_logs,
            _ => {}
        }
        let _ = config::Config::load_from_file(config_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_settings_apply_to_connect_args_preserves_flags() {
        let s = UiSettings {
            ip_stack: IpStackPref::Ipv6,
            h2_verify: true,
            no_pq: true,
            verbose_logs: false,
            sni: Some("custom.example.com".into()),
            mtu: Some(1400),
            cover_file: Some("cover.hex".into()),
            ws_domains: Some("my_domains.txt".into()),
            scan_limit: 80,
        };
        let mut args = ConnectArgs::default();
        args.h2 = true;
        args.ws = true;
        s.apply_to(&mut args);
        assert!(args.ipv6);
        assert!(!args.ipv4);
        assert!(args.h2_verify);
        assert!(args.no_pq);
        assert_eq!(args.sni.as_deref(), Some("custom.example.com"));
        assert_eq!(args.mtu, Some(1400));
        assert_eq!(args.cover_file.as_deref(), Some("cover.hex"));
        assert_eq!(args.ws_domains.as_deref(), Some("my_domains.txt"));
    }
}
