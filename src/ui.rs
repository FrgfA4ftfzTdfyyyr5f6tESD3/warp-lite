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
        "{C_CYAN}{C_BOLD}╭──────────────────────────────────────────────────────────────╮{C_RESET}"
    );
    println!(
        "{C_CYAN}{C_BOLD}│{C_RESET}  {C_BOLD}warp-lite v{}{C_RESET}  {C_DIM}•  Interactive Terminal{C_RESET}                     {C_CYAN}{C_BOLD}│{C_RESET}",
        env!("CARGO_PKG_VERSION")
    );
    println!(
        "{C_CYAN}{C_BOLD}╰──────────────────────────────────────────────────────────────╯{C_RESET}"
    );
    println!(
        "  WARP: {}  │  Endpoints: {}  │  WS: {}  │  Proton: {}  │  TURN: {}",
        badge(st.warp_ready, "Ready", "Unregistered"),
        badge(ep_ok, &ep_text, &ep_text),
        badge(st.ws_saved, "Saved", "None"),
        badge(st.proton_ready, "Ready", "None"),
        badge(st.turn_saved, "Saved", "None"),
    );
    println!(
        "  {C_DIM}Stack: {}  •  Logs: {}  •  MTU: {}  •  PQ: {}{C_RESET}\n",
        settings.ip_stack.label(),
        if settings.verbose_logs { "Verbose (Dev)" } else { "Clean" },
        settings.mtu.map(|m| m.to_string()).unwrap_or_else(|| "1280".into()),
        if settings.no_pq { "OFF" } else { "ON" },
    );
}

fn print_connect_box(mode_label: &str, settings: &UiSettings) {
    println!(
        "\n{C_GREEN}{C_BOLD}╭──────────────────────────────────────────────────────────────╮{C_RESET}"
    );
    println!(
        "{C_GREEN}{C_BOLD}│{C_RESET}  {C_GREEN}●{C_RESET} {C_BOLD}Starting:{C_RESET} {mode_label}"
    );
    println!(
        "{C_GREEN}{C_BOLD}│{C_RESET}  {C_DIM}Stack: {}  •  Press Ctrl+C to disconnect & clean up{C_RESET}",
        settings.ip_stack.label()
    );
    println!(
        "{C_GREEN}{C_BOLD}╰──────────────────────────────────────────────────────────────╯{C_RESET}\n"
    );
}

async fn launch_connect(mode_label: &str, mut args: ConnectArgs, settings: &UiSettings) {
    settings.apply_to(&mut args);
    set_clean_mode(!settings.verbose_logs);
    if !settings.verbose_logs {
        print_connect_box(mode_label, settings);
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
                if msg.contains("Access is denied") || msg.contains("os error 5") || msg.contains("TUN") {
                    eprintln!("{C_YELLOW}Tip: Run warp-lite as Administrator for TUN & routing.{C_RESET}");
                }
            }
        }
    }
    pause_enter();
}

/// Runs the Clean End-User Interactive Terminal Menu (`warp-lite` with no args or `warp-lite menu`).
pub async fn run_interactive_menu(config_path: &str) -> Result<()> {
    enable_ansi_colors();
    let mut settings = UiSettings::default();

    loop {
        clear_screen();
        print_banner(config_path, &settings);

        println!("  {C_BOLD}{C_BLUE}[Connect]{C_RESET}");
        println!("   {C_BOLD}1){C_RESET} WARP HTTP/2              {C_DIM}(--h2){C_RESET}");
        println!("   {C_BOLD}2){C_RESET} WARP H2 + Worker WS      {C_DIM}(--h2 --ws & country ProxyIP){C_RESET}");
        println!("   {C_BOLD}3){C_RESET} WARP HTTP/3 (QUIC)       {C_DIM}(--h3){C_RESET}");
        println!("   {C_BOLD}4){C_RESET} WARP WireGuard (0xC0)    {C_DIM}(--wg){C_RESET}");
        println!("   {C_BOLD}5){C_RESET} Proton / 3-Tunnel / TURN {C_DIM}(--proton / --roam / --turn){C_RESET}");
        println!();
        println!("  {C_BOLD}{C_BLUE}[Tools & Settings]{C_RESET}");
        println!("   {C_BOLD}6){C_RESET} Scan Endpoints           {C_DIM}(scan --all / --h2 / --h3 / --wg){C_RESET}");
        println!("   {C_BOLD}7){C_RESET} Accounts & Advanced      {C_DIM}(register, proton, IP stack, SNI, verbose){C_RESET}");
        println!("   {C_BOLD}0){C_RESET} Exit");
        println!();

        let choice = prompt("Select an option [0-7]: ")?;
        match choice.as_str() {
            "0" | "q" | "exit" => return Ok(()),
            "1" => {
                let mut args = ConnectArgs::default();
                args.h2 = true;
                launch_connect("WARP HTTP/2 (--h2)", args, &settings).await;
            }
            "2" => handle_ws_menu(&settings).await?,
            "3" => {
                let mut args = ConnectArgs::default();
                args.h3 = true;
                launch_connect("WARP HTTP/3 (--h3)", args, &settings).await;
            }
            "4" => {
                let mut args = ConnectArgs::default();
                args.wg = true;
                launch_connect("WARP WireGuard 0xC0 (--wg)", args, &settings).await;
            }
            "5" => handle_proton_turn_menu(&settings).await?,
            "6" => handle_scan_menu(config_path).await?,
            "7" => handle_settings_menu(config_path, &mut settings).await?,
            _ => {}
        }
    }
}

async fn handle_ws_menu(settings: &UiSettings) -> Result<()> {
    clear_screen();
    println!("{C_CYAN}{C_BOLD}── WARP H2 + Worker WebSocket (--ws) ──{C_RESET}\n");
    let has_saved = Path::new(ws_worker::WS_CONFIG_PATH).exists();
    println!(
        "  Saved config ({}): {}\n",
        ws_worker::WS_CONFIG_PATH,
        if has_saved { format!("{C_GREEN}Found{C_RESET}") } else { format!("{C_YELLOW}Not saved yet{C_RESET}") }
    );
    println!("   1) Connect with Default Cloudflare Resolver");
    println!("   2) Connect with Country ProxyIP (--ws-country)");
    println!("   3) Set / Update Worker URI (vless:// or trojan://)");
    println!("   4) Sync Domain List from doctor-dns (--ws-sync)");
    println!("   0) Back\n");

    let choice = prompt("Select [0-4]: ")?;
    match choice.as_str() {
        "1" => {
            let mut args = ConnectArgs::default();
            args.h2 = true;
            args.ws = true;
            if !has_saved {
                let uri = prompt("Paste vless:// or trojan:// URI: ")?;
                if uri.is_empty() {
                    return Ok(());
                }
                args.ws_uri = Some(uri);
            }
            launch_connect("WARP H2 + Worker WS (Default CF)", args, settings).await;
        }
        "2" => {
            println!();
            ws_worker::print_ws_countries();
            println!();
            let cc = prompt("Enter country code (e.g. us, nl, gb, de, fr): ")?;
            if cc.is_empty() {
                return Ok(());
            }
            if ws_worker::ws_country_proxyip(&cc).is_none() {
                println!("{C_RED}Unknown country code '{cc}'.{C_RESET}");
                pause_enter();
                return Ok(());
            }
            let mut args = ConnectArgs::default();
            args.h2 = true;
            args.ws = true;
            args.ws_country = Some(cc.clone());
            if !has_saved {
                let uri = prompt("Paste vless:// or trojan:// URI: ")?;
                if uri.is_empty() {
                    return Ok(());
                }
                args.ws_uri = Some(uri);
            }
            let label = format!("WARP H2 + Worker WS (Country: {})", cc.to_ascii_uppercase());
            launch_connect(&label, args, settings).await;
        }
        "3" => {
            let uri = prompt("Paste new vless:// or trojan:// URI: ")?;
            if !uri.is_empty() {
                match ws_worker::VlessWsConfig::parse(&uri)
                    .and_then(|_| ws_worker::save_ws_uri(Path::new(ws_worker::WS_CONFIG_PATH), &uri))
                {
                    Ok(()) => println!("{C_GREEN}✓ Saved to {}.{}", ws_worker::WS_CONFIG_PATH, C_RESET),
                    Err(e) => println!("{C_RED}✗ Invalid URI:{C_RESET} {e:#}"),
                }
                pause_enter();
            }
        }
        "4" => {
            println!("\n{C_CYAN}Syncing ws_domains.txt from doctor-dns...{C_RESET}");
            match ws_worker::DomainMatcher::load_or_sync_default(
                Path::new(ws_worker::DEFAULT_WS_DOMAINS_PATH),
                true,
            )
            .await
            {
                Ok(_) => println!("{C_GREEN}✓ Domain list synced.{C_RESET}"),
                Err(e) => println!("{C_RED}✗ Sync failed:{C_RESET} {e:#}"),
            }
            pause_enter();
        }
        _ => {}
    }
    Ok(())
}

async fn handle_proton_turn_menu(settings: &UiSettings) -> Result<()> {
    clear_screen();
    println!("{C_CYAN}{C_BOLD}── Proton VPN / 3-Tunnel Roam / TURN ──{C_RESET}\n");
    println!("   1) Proton Direct                  (--proton [CC])");
    println!("   2) 2-Tunnel Permanent (H2->Proton)(--h2 --proton [CC])");
    println!("   3) 2-Tunnel Roam (H2->Proton->UDP)(--h2 --roam --proton [CC])");
    println!("   4) 3-Tunnel WARP H3 Roam          (--h2 --roam --proton [CC] --h3)");
    println!("   5) 3-Tunnel WARP WG Roam          (--h2 --roam --proton [CC] --wg)");
    println!("   6) WireGuard over TURN            (--proton [CC] --turn)");
    println!("   0) Back\n");

    let choice = prompt("Select [0-6]: ")?;
    if choice == "0" || choice.is_empty() {
        return Ok(());
    }
    let cc = prompt("Proton country code (leave empty for active/random): ")?;
    let cc_opt = if cc.is_empty() { None } else { Some(cc) };

    let mut args = ConnectArgs::default();
    args.proton = true;
    args.proton_country = cc_opt;

    let label = match choice.as_str() {
        "1" => "Proton Direct",
        "2" => {
            args.h2 = true;
            "2-Tunnel Permanent (H2 -> Proton)"
        }
        "3" => {
            args.h2 = true;
            args.roam = true;
            "2-Tunnel Roam (H2 -> Proton -> Direct)"
        }
        "4" => {
            args.h2 = true;
            args.roam = true;
            args.h3 = true;
            "3-Tunnel WARP H3 Migration"
        }
        "5" => {
            args.h2 = true;
            args.roam = true;
            args.wg = true;
            "3-Tunnel WARP WG Roam"
        }
        "6" => {
            args.turn = true;
            if !Path::new(turn::TURN_CONFIG_PATH).exists() {
                let srv = prompt("TURN server (e.g. turn.cloudflare.com:443): ")?;
                if srv.is_empty() {
                    return Ok(());
                }
                let proto = prompt("TURN proto [udp|tcp|tls|tls6] (default tls): ")?;
                let user = prompt("TURN username: ")?;
                let pass = prompt("TURN password: ")?;
                args.turn_server = Some(srv);
                args.turn_proto = Some(crate::turn::TurnProto::parse(
                    if proto.is_empty() { "tls" } else { &proto },
                )?);
                args.turn_user = Some(user);
                args.turn_pass = Some(pass);
                args.turn_save = true;
            }
            "WireGuard over TURN"
        }
        _ => return Ok(()),
    };

    launch_connect(label, args, settings).await;
    Ok(())
}

async fn handle_scan_menu(config_path: &str) -> Result<()> {
    clear_screen();
    println!("{C_CYAN}{C_BOLD}── Scan Cloudflare Endpoints ──{C_RESET}\n");
    println!("   1) Scan All (H2 + H3 + WG)");
    println!("   2) Scan H2/TLS only");
    println!("   3) Scan QUIC/H3 only (via in-RAM H2 tunnel)");
    println!("   4) Scan WireGuard 0xC0 only");
    println!("   0) Back\n");

    let choice = prompt("Select [0-4]: ")?;
    let proto = match choice.as_str() {
        "1" => scan::ScanProto::All,
        "2" => scan::ScanProto::H2,
        "3" => scan::ScanProto::H3,
        "4" => scan::ScanProto::Wg,
        _ => return Ok(()),
    };
    let lim_str = prompt("Limit per protocol (default 60): ")?;
    let limit = if lim_str.is_empty() {
        None
    } else {
        Some(lim_str.parse::<usize>().unwrap_or(60))
    };

    let sargs = scan::ScanArgs {
        proto,
        limit,
        ..Default::default()
    };
    println!();
    if let Err(e) = scan::run_scan(config_path, sargs).await {
        eprintln!("\n{C_RED}✗ Scan error:{C_RESET} {e:#}");
    }
    pause_enter();
    Ok(())
}

async fn handle_settings_menu(config_path: &str, settings: &mut UiSettings) -> Result<()> {
    loop {
        clear_screen();
        println!("{C_CYAN}{C_BOLD}── Accounts & Advanced Settings ──{C_RESET}\n");
        println!("   1) WARP Register (--force)       2) WARP Refresh / Rotate Keys");
        println!("   3) Proton Login                  4) Proton Sync Servers");
        println!("   5) Proton Select Country         6) Proton Logout");
        println!("   7) IP Stack: {:<18}  8) H2 Verify: {}",
            settings.ip_stack.label(),
            if settings.h2_verify { "ON" } else { "OFF" }
        );
        println!("   9) Verbose Dev Logs: {:<10}  10) Custom SNI / MTU / PQ",
            if settings.verbose_logs { "ON" } else { "OFF" }
        );
        println!("   11) Cover File (.hex)            12) Reset WARP Config");
        println!("   0) Back\n");

        let choice = prompt("Select [0-12]: ")?;
        match choice.as_str() {
            "0" | "" => return Ok(()),
            "1" => {
                if let Err(e) = cli::register_device(config_path, true).await {
                    eprintln!("{C_RED}✗{C_RESET} {e:#}");
                }
                pause_enter();
            }
            "2" => {
                let sub = prompt("1=Refresh, 2=Rotate Keys: ")?;
                let res = if sub == "2" {
                    cli::rotate_keys(config_path).await
                } else {
                    cli::refresh_config(config_path).await
                };
                if let Err(e) = res {
                    eprintln!("{C_RED}✗{C_RESET} {e:#}");
                }
                pause_enter();
            }
            "3" => {
                if let Err(e) = crate::providers::proton::run_proton_login().await {
                    eprintln!("{C_RED}✗{C_RESET} {e:#}");
                }
                pause_enter();
            }
            "4" => {
                if let Err(e) = crate::providers::proton::run_proton_sync().await {
                    eprintln!("{C_RED}✗{C_RESET} {e:#}");
                }
                pause_enter();
            }
            "5" => {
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
            "6" => {
                if let Err(e) = crate::providers::proton::run_proton_logout().await {
                    eprintln!("{C_RED}✗{C_RESET} {e:#}");
                }
                pause_enter();
            }
            "7" => {
                settings.ip_stack = match settings.ip_stack {
                    IpStackPref::Auto => IpStackPref::Ipv6,
                    IpStackPref::Ipv6 => IpStackPref::Ipv4,
                    IpStackPref::Ipv4 => IpStackPref::Auto,
                };
            }
            "8" => settings.h2_verify = !settings.h2_verify,
            "9" => settings.verbose_logs = !settings.verbose_logs,
            "10" => {
                let sni = prompt("Custom SNI (empty=keep/default): ")?;
                if !sni.is_empty() {
                    settings.sni = Some(sni);
                }
                let mtu = prompt("Custom MTU 576..9000 (empty=1280): ")?;
                if !mtu.is_empty() {
                    if let Ok(m) = mtu.parse::<u16>() {
                        if (576..=9000).contains(&m) {
                            settings.mtu = Some(m);
                        }
                    }
                }
                let pq = prompt("Post-Quantum TLS? [y/n]: ")?;
                if pq.eq_ignore_ascii_case("n") {
                    settings.no_pq = true;
                } else if pq.eq_ignore_ascii_case("y") {
                    settings.no_pq = false;
                }
            }
            "11" => {
                let p = prompt("Cover file path (empty to clear): ")?;
                settings.cover_file = if p.is_empty() { None } else { Some(p) };
            }
            "12" => {
                let confirm = prompt("Delete WARP config.json? Type YES: ")?;
                if confirm == "YES" {
                    if let Err(e) = cli::reset_config(config_path).await {
                        eprintln!("{C_RED}✗{C_RESET} {e:#}");
                    }
                    pause_enter();
                }
            }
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
        };
        let mut args = ConnectArgs::default();
        args.h2 = true;
        s.apply_to(&mut args);
        assert!(!args.ipv4 && args.ipv6);
        assert!(args.h2_verify);
        assert!(args.no_pq);
        assert_eq!(args.sni.as_deref(), Some("custom.example.com"));
        assert_eq!(args.mtu, Some(1400));
        assert_eq!(args.cover_file.as_deref(), Some("cover.hex"));
    }
}
