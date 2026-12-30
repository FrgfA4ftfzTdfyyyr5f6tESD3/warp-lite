use crate::error::Result;
use crate::{anyhow, bail};
use std::path::Path;

use crate::{config, register, scan};

const HELP_TEXT: &str = "\
Lightweight Cloudflare WARP client (MASQUE H3/H2 & WireGuard)

Usage: warp-lite [COMMAND] [OPTIONS]

Commands:
  menu         Launch interactive terminal menu (default when no args are given)
  connect      Connect to the Cloudflare WARP tunnel
  register     Register new MASQUE and WireGuard device profiles in config.json
  refresh      Fetch latest endpoints, peer keys, and policy via GET /v0/reg/{id}
  rotate-keys  Rotate P-256 and X25519 keys in-place via PATCH /v0/reg/{id}
  scan         Scan Cloudflare Anycast endpoints for H2/TLS and/or WireGuard 0xC0
  proton       Manage Proton VPN session (login, sync, select, logout)
  reset        Delete device registrations on Cloudflare and remove config.json

Options (connect):
  -4, --ipv4                       Force IPv4 endpoint (ignore IPv6 endpoints)
  -6, --ipv6                       Force IPv6 endpoint (ignore IPv4 endpoints)
      --h3                         Use MASQUE HTTP/3 (QUIC) to WARP
      --h2                         Use HTTP/2 over TCP + BoringSSL to WARP
      --wg                         Use WireGuard (WARP 0xC0)
      --wg-legacy                  Use standard WireGuard framing (0x01..0x04)
      --wg-conf <PATH>             Use WireGuard with a standard .conf file
      --proton [CC]                Use Proton VPN session (random in [CC] or saved server)
      --turn [HOST:PORT]           Relay non-WARP WireGuard via TURN (omit value to use saved turn.json)
      --turn-server <HOST:PORT>    Explicit TURN server HOST:PORT (alias for --turn HOST:PORT)
      --turn-proto <PROTO>         TURN transport: udp|udp4|udp6|tcp|tcp4|tcp6|tls|tls4|tls6 (default: udp)
      --turn-port <PORT>           Override TURN server port (e.g. 443, 5349, 3478, 80)
      --turn-user <USER>           TURN username
      --turn-pass <PASS>           TURN password
      --turn-realm <REALM>         TURN realm (optional)
      --turn-sni <HOST>            TURN TLS SNI override (default: turn.cloudflare.com for CF IPs)
      --turn-save                  Save TURN settings to turn.json for future `--turn` runs
      --no-pq                      Disable Post-Quantum key exchange
      --roam                       Enable migration/roaming in chained modes (without it: permanent)
      --sni <HOSTNAME>             Set and persist custom TLS SNI hostname
      --h2-verify                  Verify H2 stability (20 packets) across Cloudflare SNIs before use
      --ws [VLESS_OR_TROJAN_URI]   (--h2 only) Route matching domains via Worker WebSocket (saves/loads ws.json)
      --ws-country <CODE|list>     Override --ws resolver with country ProxyIP domain (e.g. us, nl, gb, tw)
      --ws-domains <PATH>          Domain list file for --ws (default: auto-sync ws_domains.txt from doctor-dns)
      --ws-sync                    Re-download ws_domains.txt from doctor-dns GitHub/jsDelivr
      --cover-file <PATH>          Replay Protocol 19 (.hex/.bin) cover on direct UDP
      --mtu <576..=9000>           Set TUN interface MTU
  -h, --help                       Print help
  -V, --version                    Print version

Options (register):
  -f, --force                      Overwrite an existing config.json file

Options (scan):
      --h2                         Scan MASQUE H2/TLS endpoints (default, IPv4+IPv6)
      --h3                         Scan MASQUE QUIC/H3 endpoints via an in-RAM H2 tunnel
      --wg                         Scan WireGuard 0xC0 endpoints (IPv4+IPv6)
      --all                        Scan H2/TLS, QUIC/H3, and WireGuard 0xC0 endpoints (IPv4+IPv6)
      --limit <N>                  Maximum candidate endpoints per protocol (persisted in endpoints.json)

Options (proton):
  login [--user <U> --pass <P> [--totp <CODE>]]
                                   Authenticate Proton VPN account (interactive if omitted)
  sync                             Fetch and cache Proton WireGuard servers
  select [CC] [-4|-6]              Select a Proton server/country and IP family preference
  logout                           Clear saved Proton VPN session and cached servers

Examples:
  warp-lite connect --h3
  warp-lite connect --h2 -6
  warp-lite connect --h2 --proton NL --roam
  warp-lite connect --proton NL --turn 141.101.90.1:443 --turn-proto tls --turn-user <U> --turn-pass <P>
  warp-lite connect --wg-conf my.conf --turn 141.101.90.1:443 --turn-proto tls --turn-user <U> --turn-pass <P>
  warp-lite register --force
  warp-lite refresh
  warp-lite rotate-keys
  warp-lite reset
  warp-lite scan --all --limit 60";

/// Holds parsed CLI options for establishing a tunnel connection.
pub struct ConnectArgs {
    pub ipv4: bool,
    pub ipv6: bool,
    pub h2: bool,
    pub wg: bool,
    pub wg_legacy: bool,
    pub wg_conf: Option<String>,
    pub proton: bool,
    pub proton_country: Option<String>,
    pub turn: bool,
    pub turn_save: bool,
    pub turn_server: Option<String>,
    pub turn_port: Option<u16>,
    pub turn_proto: Option<crate::turn::TurnProto>,
    pub turn_user: Option<String>,
    pub turn_pass: Option<String>,
    pub turn_realm: Option<String>,
    pub turn_sni: Option<String>,
    pub no_pq: bool,
    pub roam: bool,
    pub h3: bool,
    pub h2_verify: bool,
    pub sni: Option<String>,
    pub ws: bool,
    pub ws_uri: Option<String>,
    pub ws_country: Option<String>,
    pub ws_domains: Option<String>,
    pub ws_sync: bool,
    pub cover_file: Option<String>,
    pub mtu: Option<u16>,
}

impl ConnectArgs {
    pub fn has_turn_flags(&self) -> bool {
        self.turn
            || self.turn_save
            || self.turn_server.is_some()
            || self.turn_port.is_some()
            || self.turn_proto.is_some()
            || self.turn_user.is_some()
            || self.turn_pass.is_some()
            || self.turn_realm.is_some()
            || self.turn_sni.is_some()
    }
}

impl Default for ConnectArgs {
    /// Returns default `connect` options with `mtu` unset.
    fn default() -> Self {
        Self {
            ipv4: false,
            ipv6: false,
            h2: false,
            h3: false,
            wg: false,
            wg_legacy: false,
            wg_conf: None,
            proton: false,
            proton_country: None,
            turn: false,
            turn_save: false,
            turn_server: None,
            turn_port: None,
            turn_proto: None,
            turn_user: None,
            turn_pass: None,
            turn_realm: None,
            turn_sni: None,
            no_pq: false,
            roam: false,
            h2_verify: false,
            sni: None,
            ws: false,
            ws_uri: None,
            ws_country: None,
            ws_domains: None,
            ws_sync: false,
            cover_file: None,
            mtu: None,
        }
    }
}

pub(crate) enum ParsedCommand {
    Menu,
    Help,
    Version,
    Reset,
    Register {
        force: bool,
    },
    Refresh,
    RotateKeys,
    Scan(scan::ScanArgs),
    Proton {
        sub: String,
        country: Option<String>,
        prefer_ipv6_opt: Option<bool>,
        user: Option<String>,
        pass: Option<String>,
        totp: Option<String>,
    },
    Connect(ConnectArgs),
}

fn next_arg_value(
    args: &[String],
    idx: &mut usize,
    inline_val: Option<&str>,
    flag: &str,
) -> Result<String> {
    if let Some(v) = inline_val {
        return Ok(v.to_string());
    }
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| anyhow!("missing value for {flag}"))
}

fn parse_cli_args() -> Result<ParsedCommand> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    parse_cli_args_from(&raw)
}

pub(crate) fn parse_cli_args_from(raw: &[String]) -> Result<ParsedCommand> {
    if raw.is_empty() {
        return Ok(ParsedCommand::Menu);
    }

    let mut idx = 0usize;
    let first = raw[0].as_str();
    match first {
        "menu" => return Ok(ParsedCommand::Menu),
        "-h" | "--help" => return Ok(ParsedCommand::Help),
        "-V" | "--version" => return Ok(ParsedCommand::Version),
        "reset" => {
            if let Some(arg) = raw.get(1).map(String::as_str) {
                if arg == "-h" || arg == "--help" {
                    return Ok(ParsedCommand::Help);
                }
                bail!("unexpected argument '{arg}' for `reset`");
            }
            return Ok(ParsedCommand::Reset);
        }
        "register" => {
            let mut force = false;
            for arg in raw.iter().skip(1).map(String::as_str) {
                match arg {
                    "-f" | "--force" => force = true,
                    "-h" | "--help" => return Ok(ParsedCommand::Help),
                    other => bail!("unexpected argument '{other}' for `register`"),
                }
            }
            return Ok(ParsedCommand::Register { force });
        }
        "refresh" => {
            if let Some(arg) = raw.get(1).map(String::as_str) {
                if arg == "-h" || arg == "--help" {
                    return Ok(ParsedCommand::Help);
                }
                bail!("unexpected argument '{arg}' for `refresh`");
            }
            return Ok(ParsedCommand::Refresh);
        }
        "rotate-keys" => {
            if let Some(arg) = raw.get(1).map(String::as_str) {
                if arg == "-h" || arg == "--help" {
                    return Ok(ParsedCommand::Help);
                }
                bail!("unexpected argument '{arg}' for `rotate-keys`");
            }
            return Ok(ParsedCommand::RotateKeys);
        }
        "scan" => {
            let mut sargs = scan::ScanArgs::default();
            let mut i = 1usize;
            while i < raw.len() {
                let token = raw[i].as_str();
                let (flag, inline_val) = match token.split_once('=') {
                    Some((k, v)) if k.starts_with("--") => (k, Some(v)),
                    _ => (token, None),
                };
                match flag {
                    "-h" | "--help" => return Ok(ParsedCommand::Help),
                    "--h2" => sargs.proto = scan::ScanProto::H2,
                    "--h3" => sargs.proto = scan::ScanProto::H3,
                    "--wg" => sargs.proto = scan::ScanProto::Wg,
                    "--all" => sargs.proto = scan::ScanProto::All,
                    "--limit" => {
                        let s = next_arg_value(&raw, &mut i, inline_val, flag)?;
                        sargs.limit = Some(s.parse().map_err(|_| anyhow!("invalid --limit '{s}'"))?);
                    }
                    other => bail!("unexpected argument '{other}' for `scan`"),
                }
                i += 1;
            }
            return Ok(ParsedCommand::Scan(sargs));
        }
        "proton" => {
            if raw.len() < 2 {
                bail!("usage: warp-lite proton <login|sync|select|logout> [OPTIONS]");
            }
            let sub = raw[1].clone();
            if sub != "login" && sub != "sync" && sub != "select" && sub != "logout" {
                bail!(
                    "unknown proton subcommand '{sub}' (expected `login`, `sync`, `select`, or `logout`)"
                );
            }
            let mut country = None;
            let mut prefer_ipv6_opt = None;
            let mut user = None;
            let mut pass = None;
            let mut totp = None;
            let mut i = 2usize;
            while i < raw.len() {
                let token = raw[i].as_str();
                let (flag, inline_val) = match token.split_once('=') {
                    Some((k, v)) if k.starts_with("--") => (k, Some(v)),
                    _ => (token, None),
                };
                match flag {
                    "-h" | "--help" => return Ok(ParsedCommand::Help),
                    "-4" | "--ipv4" if sub == "select" => prefer_ipv6_opt = Some(false),
                    "-6" | "--ipv6" if sub == "select" => prefer_ipv6_opt = Some(true),
                    "--user" if sub == "login" => {
                        user = Some(next_arg_value(&raw, &mut i, inline_val, flag)?);
                    }
                    "--pass" if sub == "login" => {
                        pass = Some(next_arg_value(&raw, &mut i, inline_val, flag)?);
                    }
                    "--totp" if sub == "login" => {
                        totp = Some(next_arg_value(&raw, &mut i, inline_val, flag)?);
                    }
                    other if !other.starts_with('-') && sub == "select" && country.is_none() => {
                        country = Some(other.to_string());
                    }
                    other => bail!("unexpected argument '{other}' for `proton {sub}`"),
                }
                i += 1;
            }
            return Ok(ParsedCommand::Proton {
                sub,
                country,
                prefer_ipv6_opt,
                user,
                pass,
                totp,
            });
        }
        "connect" => idx = 1,
        _ => {}
    }

    let mut out = ConnectArgs::default();
    while idx < raw.len() {
        let token = raw[idx].as_str();
        let (flag, inline_val) = match token.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (token, None),
        };
        match flag {
            "-h" | "--help" => return Ok(ParsedCommand::Help),
            "-V" | "--version" => return Ok(ParsedCommand::Version),
            "-4" | "--ipv4" => out.ipv4 = true,
            "-6" | "--ipv6" => out.ipv6 = true,
            "--h2" => out.h2 = true,
            "--wg" => out.wg = true,
            "--wg-legacy" => out.wg_legacy = true,
            "--wg-conf" => {
                out.wg_conf = Some(next_arg_value(&raw, &mut idx, inline_val, flag)?);
            }
            "--proton" => {
                out.proton = true;
                if let Some(v) = inline_val {
                    out.proton_country = Some(v.to_string());
                } else if let Some(next) = raw.get(idx + 1) {
                    if !next.starts_with('-') {
                        out.proton_country = Some(next.clone());
                        idx += 1;
                    }
                }
            }
            "--turn" => {
                out.turn = true;
                if let Some(v) = inline_val {
                    out.turn_server = Some(v.to_string());
                } else if let Some(next) = raw.get(idx + 1) {
                    if !next.starts_with('-') {
                        out.turn_server = Some(next.clone());
                        idx += 1;
                    }
                }
            }
            "--turn-server" => {
                out.turn = true;
                out.turn_server = Some(next_arg_value(&raw, &mut idx, inline_val, flag)?);
            }
            "--turn-port" => {
                out.turn = true;
                let s = next_arg_value(&raw, &mut idx, inline_val, flag)?;
                let port: u16 = s.parse().map_err(|_| anyhow!("invalid --turn-port '{s}'"))?;
                if port == 0 {
                    bail!("--turn-port must be between 1 and 65535");
                }
                out.turn_port = Some(port);
            }
            "--turn-save" => {
                out.turn = true;
                out.turn_save = true;
            }
            "--turn-proto" => {
                let val = next_arg_value(&raw, &mut idx, inline_val, flag)?;
                out.turn_proto = Some(crate::turn::TurnProto::parse(&val)?);
            }
            "--turn-user" => {
                out.turn_user = Some(next_arg_value(&raw, &mut idx, inline_val, flag)?);
            }
            "--turn-pass" => {
                out.turn_pass = Some(next_arg_value(&raw, &mut idx, inline_val, flag)?);
            }
            "--turn-realm" => {
                out.turn_realm = Some(next_arg_value(&raw, &mut idx, inline_val, flag)?);
            }
            "--turn-sni" => {
                out.turn_sni = Some(next_arg_value(&raw, &mut idx, inline_val, flag)?);
            }
            "--no-pq" => out.no_pq = true,
            "--roam" => out.roam = true,
            "--h3" => out.h3 = true,
            "--h2-verify" => out.h2_verify = true,
            "--sni" => {
                out.sni = Some(next_arg_value(&raw, &mut idx, inline_val, flag)?);
            }
            "--ws" => {
                out.ws = true;
                if let Some(v) = inline_val {
                    out.ws_uri = Some(v.to_string());
                } else if let Some(next) = raw.get(idx + 1) {
                    if !next.starts_with('-') {
                        out.ws_uri = Some(next.clone());
                        idx += 1;
                    }
                }
            }
            "--ws-country" => {
                out.ws = true;
                out.ws_country = Some(next_arg_value(&raw, &mut idx, inline_val, flag)?);
            }
            "--ws-domains" => {
                out.ws_domains = Some(next_arg_value(&raw, &mut idx, inline_val, flag)?);
            }
            "--ws-sync" => {
                out.ws = true;
                out.ws_sync = true;
            }
            "--cover-file" => {
                out.cover_file = Some(next_arg_value(&raw, &mut idx, inline_val, flag)?);
            }
            "--mtu" => {
                let val_str = next_arg_value(&raw, &mut idx, inline_val, flag)?;
                let mtu: u16 = val_str
                    .parse()
                    .map_err(|_| anyhow!("invalid --mtu value '{val_str}'"))?;
                if !(576..=9000).contains(&mtu) {
                    bail!("--mtu must be between 576 and 9000 (got {mtu})");
                }
                out.mtu = Some(mtu);
            }
            other => bail!("unexpected argument '{other}' found\n\nUse `--help` for usage."),
        }
        idx += 1;
    }

    if out.ipv4 && out.ipv6 {
        bail!("cannot combine -4/--ipv4 with -6/--ipv6");
    }
    let ws_list_only = out
        .ws_country
        .as_deref()
        .is_some_and(|c| c.eq_ignore_ascii_case("list"));

    if !ws_list_only
        && !out.h3
        && !out.h2
        && !out.wg
        && !out.wg_legacy
        && !out.proton
        && out.wg_conf.is_none()
    {
        bail!("missing protocol flag for `connect` (use --h3, --h2, --wg, --wg-legacy, --proton [CC], or --wg-conf <PATH>)");
    }

    if out.has_turn_flags() {
        if !out.proton && out.wg_conf.is_none() {
            bail!("--turn only supports non-WARP WireGuard peers (`--proton [CC]` or `--wg-conf <PATH>`); Cloudflare TURN blocks relaying to Cloudflare WARP endpoints");
        }
        if out.h2 || out.h3 || out.wg || out.wg_legacy || out.roam {
            bail!("--turn cannot be combined with WARP or chained modes (--h2, --h3, --wg, --wg-legacy, --roam)");
        }
    }

    if !ws_list_only && (out.ws || out.ws_domains.is_some() || out.ws_country.is_some()) {
        if !out.ws {
            bail!("--ws-domains requires --ws");
        }
        if !out.h2 || out.proton || out.wg_conf.is_some() || out.h3 || out.wg || out.wg_legacy || out.roam {
            bail!("--ws split-tunneling is only supported in standalone `--h2` mode");
        }
        if let Some(ref cc) = out.ws_country {
            if crate::ws_worker::ws_country_proxyip(cc).is_none() {
                bail!(
                    "unknown --ws-country '{cc}' (run `--ws-country list` to see supported codes)"
                );
            }
        }
    }

    Ok(ParsedCommand::Connect(out))
}

/// Parses CLI arguments, executes `reset` or `register` if requested, and returns `ConnectArgs` for `connect`.
pub async fn handle_cli(config_path: &str) -> Result<Option<ConnectArgs>> {
    let parsed = parse_cli_args()?;
    execute_parsed_command(config_path, parsed).await
}

pub(crate) async fn execute_parsed_command(
    config_path: &str,
    parsed: ParsedCommand,
) -> Result<Option<ConnectArgs>> {
    match parsed {
        ParsedCommand::Menu => {
            crate::ui::run_interactive_menu(config_path).await?;
            Ok(None)
        }
        ParsedCommand::Help => {
            println!("{HELP_TEXT}");
            Ok(None)
        }
        ParsedCommand::Version => {
            println!("warp-lite {}", env!("CARGO_PKG_VERSION"));
            Ok(None)
        }
        ParsedCommand::Reset => {
            reset_config(config_path).await?;
            Ok(None)
        }
        ParsedCommand::Register { force } => {
            register_device(config_path, force).await?;
            Ok(None)
        }
        ParsedCommand::Refresh => {
            refresh_config(config_path).await?;
            Ok(None)
        }
        ParsedCommand::RotateKeys => {
            rotate_keys(config_path).await?;
            Ok(None)
        }
        ParsedCommand::Scan(sargs) => {
            scan::run_scan(config_path, sargs).await?;
            Ok(None)
        }
        ParsedCommand::Proton {
            sub,
            country,
            prefer_ipv6_opt,
            user,
            pass,
            totp,
        } => {
            match sub.as_str() {
                "login" => {
                    if let (Some(u), Some(p)) = (user.as_deref(), pass.as_deref()) {
                        crate::providers::proton::run_proton_login_with_credentials(
                            u,
                            p,
                            totp.as_deref(),
                        )
                        .await?;
                    } else {
                        crate::providers::proton::run_proton_login().await?;
                    }
                }
                "sync" => {
                    crate::providers::proton::run_proton_sync().await?;
                }
                "select" => {
                    crate::providers::proton::run_proton_select(
                        country.as_deref(),
                        prefer_ipv6_opt,
                    )
                    .await?;
                }
                "logout" => {
                    crate::providers::proton::run_proton_logout().await?;
                }
                _ => unreachable!(),
            }
            Ok(None)
        }
        ParsedCommand::Connect(args) => Ok(Some(args)),
    }
}

/// Removes an existing configuration file and deregisters its devices on Cloudflare.
pub async fn reset_config(config_path: &str) -> Result<()> {
    if !Path::new(config_path).exists() {
        println!("[CLI] No existing {config_path} found.");
        return Ok(());
    }

    if let Ok(cfg) = config::Config::load_from_file(config_path) {
        for (label, id, tok) in [
            ("MASQUE", cfg.id.as_str(), cfg.access_token.as_str()),
            (
                "WireGuard",
                cfg.wireguard.as_ref().map(|w| w.id.as_str()).unwrap_or(""),
                cfg.wireguard.as_ref().map(|w| w.access_token.as_str()).unwrap_or(""),
            ),
            (
                "quic_migration",
                cfg.quic_migration.as_ref().map(|q| q.id.as_str()).unwrap_or(""),
                cfg.quic_migration.as_ref().map(|q| q.access_token.as_str()).unwrap_or(""),
            ),
        ] {
            if !id.is_empty() && !tok.is_empty() {
                match register::delete_device(id, tok).await {
                    Ok(()) => println!("[RESET] Deleted {label} device {id} on Cloudflare."),
                    Err(err) => eprintln!("[RESET] Warning: failed to delete {label} {id}: {err}"),
                }
            }
        }
    }

    std::fs::remove_file(config_path)?;
    println!("[CLI] Removed {config_path}.");
    Ok(())
}

/// Registers new MASQUE and WireGuard WARP profiles via `/v0/reg` and saves them into `config_path`.
pub async fn register_device(config_path: &str, force: bool) -> Result<()> {
    if Path::new(config_path).exists() && !force {
        bail!("{config_path} already exists. Use `register --force` to overwrite it.");
    }

    println!("[REGISTER] Registering MASQUE profile via /v0/reg (secp256r1)...");
    let (priv_key_der, pub_key_der) = register::generate_ec_keypair()?;
    let account = register::register_masque("PC", "en_US", &pub_key_der, None).await?;
    let mut new_cfg =
        config::Config::from_account_data(&account, &account.token, &priv_key_der)?;

    println!("[REGISTER] Creating independent WireGuard registration via /v0/reg...");
    match register::register_wireguard("PC", "en_US", None).await {
        Ok((wg_account, wg_priv_key, wg_pub_key)) => {
            new_cfg.wireguard = Some(config::WireGuardConfig::from_account_data(
                &wg_account,
                wg_priv_key,
                wg_pub_key,
            )?);
        }
        Err(err) => {
            eprintln!(
                "[REGISTER] Warning: WireGuard registration failed (continuing with MASQUE only): {err}"
            );
        }
    }

    println!("[REGISTER] Creating independent MASQUE profile (`quic_migration`)...");
    match register_masque_profile().await {
        Ok(mig_cfg) => {
            new_cfg.quic_migration = Some(Box::new(mig_cfg));
        }
        Err(err) => {
            eprintln!(
                "[REGISTER] Warning: quic_migration MASQUE registration failed: {err}"
            );
        }
    }

    new_cfg.save(config_path)?;
    println!("[REGISTER] Saved new {config_path} successfully!");
    Ok(())
}

async fn register_masque_profile() -> Result<config::Config> {
    let (priv_key_der, pub_key_der) = register::generate_ec_keypair()?;
    let account = register::register_masque("PC", "en_US", &pub_key_der, None).await?;
    config::Config::from_account_data(&account, &account.token, &priv_key_der)
}

/// Refreshes endpoints, peer keys, and tunnel IPs from `GET /v0/reg/{id}`.
pub async fn refresh_config(config_path: &str) -> Result<()> {
    let mut cfg = config::Config::load_from_file(config_path)?;

    println!("[REFRESH] Fetching MASQUE config via GET /v0/reg/{}...", cfg.id);
    let main_acc = register::get_device(&cfg.id, &cfg.access_token).await?;
    cfg.update_from_account_data(&main_acc)?;
    println!(
        "[REFRESH] MASQUE endpoints: v4={}, v6={}, ports={:?}",
        cfg.endpoint_v4, cfg.endpoint_v6, cfg.endpoint_ports
    );

    if let Some(ref mut wg) = cfg.wireguard {
        match register::get_device(&wg.id, &wg.access_token).await {
            Ok(wg_acc) => {
                wg.update_from_account_data(&wg_acc)?;
                println!(
                    "[REFRESH] WireGuard endpoints: v4={}, v6={}, ports={:?}",
                    wg.endpoint_v4, wg.endpoint_v6, wg.endpoint_ports
                );
            }
            Err(err) => eprintln!("[REFRESH] Warning: WireGuard refresh failed: {err}"),
        }
    }

    if let Some(ref mut qm) = cfg.quic_migration {
        match register::get_device(&qm.id, &qm.access_token).await {
            Ok(qm_acc) => {
                qm.update_from_account_data(&qm_acc)?;
                println!("[REFRESH] Refreshed `quic_migration` profile.");
            }
            Err(err) => eprintln!("[REFRESH] Warning: `quic_migration` refresh failed: {err}"),
        }
    }

    cfg.save(config_path)?;
    println!("[REFRESH] Updated {config_path} successfully.");
    Ok(())
}

/// Rotates P-256 and X25519 keys in-place via `PATCH /v0/reg/{id}` while keeping the same account.
pub async fn rotate_keys(config_path: &str) -> Result<()> {
    let mut cfg = config::Config::load_from_file(config_path)?;

    println!("[ROTATE] Rotating MASQUE P-256 key via PATCH /v0/reg/{}...", cfg.id);
    let (new_priv_der, new_pub_der) = register::generate_ec_keypair()?;
    let main_acc =
        register::rotate_masque_key(&cfg.id, &cfg.access_token, &new_pub_der).await?;
    cfg.private_key = crate::util::b64_encode(&new_priv_der);
    cfg.update_from_account_data(&main_acc)?;
    println!("[ROTATE] MASQUE key rotated successfully.");

    if let Some(ref mut wg) = cfg.wireguard {
        let (new_wg_priv, new_wg_pub) = register::generate_wg_keypair();
        match register::rotate_wireguard_key(&wg.id, &wg.access_token, &new_wg_pub).await {
            Ok(wg_acc) => {
                wg.private_key = new_wg_priv;
                wg.public_key = new_wg_pub;
                wg.update_from_account_data(&wg_acc)?;
                println!("[ROTATE] WireGuard X25519 key rotated successfully.");
            }
            Err(err) => eprintln!("[ROTATE] Warning: WireGuard key rotation failed: {err}"),
        }
    }

    if let Some(ref mut qm) = cfg.quic_migration {
        let (qm_priv, qm_pub) = register::generate_ec_keypair()?;
        match register::rotate_masque_key(&qm.id, &qm.access_token, &qm_pub).await {
            Ok(qm_acc) => {
                qm.private_key = crate::util::b64_encode(&qm_priv);
                qm.update_from_account_data(&qm_acc)?;
                println!("[ROTATE] `quic_migration` P-256 key rotated successfully.");
            }
            Err(err) => eprintln!("[ROTATE] Warning: `quic_migration` key rotation failed: {err}"),
        }
    }

    cfg.save(config_path)?;
    println!("[ROTATE] Saved rotated keys to {config_path}.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn cli_parses_flags_and_rejects_invalid() {
        let cmd = parse_cli_args_from(&s(&[
            "connect",
            "--h2",
            "--wg-conf=test.conf",
            "--h3",
            "--sni",
            "chatgpt.com",
            "--mtu=1280",
        ]))
        .unwrap();
        match cmd {
            ParsedCommand::Connect(c) => {
                assert!(c.h2 && c.h3);
                assert_eq!(c.sni.as_deref(), Some("chatgpt.com"));
                assert_eq!(c.mtu, Some(1280));
                assert_eq!(c.wg_conf.as_deref(), Some("test.conf"));
            }
            _ => panic!("expected Connect"),
        }

        assert!(matches!(
            parse_cli_args_from(&s(&["register", "--force"])).unwrap(),
            ParsedCommand::Register { force: true }
        ));
        assert!(parse_cli_args_from(&s(&["register", "-6"])).is_err());
        assert!(matches!(
            parse_cli_args_from(&s(&["refresh"])).unwrap(),
            ParsedCommand::Refresh
        ));
        assert!(parse_cli_args_from(&s(&["refresh", "--api-ip", "162.159.198.2"])).is_err());
        assert!(matches!(
            parse_cli_args_from(&s(&["rotate-keys"])).unwrap(),
            ParsedCommand::RotateKeys
        ));
        assert!(matches!(
            parse_cli_args_from(&s(&["scan", "--all", "--limit", "12"])).unwrap(),
            ParsedCommand::Scan(scan::ScanArgs {
                proto: scan::ScanProto::All,
                limit: Some(12),
                ..
            })
        ));
        assert!(matches!(
            parse_cli_args_from(&s(&["scan", "--wg"])).unwrap(),
            ParsedCommand::Scan(scan::ScanArgs {
                proto: scan::ScanProto::Wg,
                ..
            })
        ));
        assert!(matches!(
            parse_cli_args_from(&s(&["scan", "--h3"])).unwrap(),
            ParsedCommand::Scan(scan::ScanArgs {
                proto: scan::ScanProto::H3,
                ..
            })
        ));
        assert!(parse_cli_args_from(&s(&["scan", "-4"])).is_err());
        assert!(parse_cli_args_from(&s(&["scan", "--save"])).is_err());
        assert!(matches!(
            parse_cli_args_from(&s(&["reset"])).unwrap(),
            ParsedCommand::Reset
        ));
        assert!(parse_cli_args_from(&s(&["reset", "--local-only"])).is_err());
        assert!(matches!(
            parse_cli_args_from(&s(&["connect", "-4", "--h2"])).unwrap(),
            ParsedCommand::Connect(ConnectArgs {
                ipv4: true,
                ipv6: false,
                h2: true,
                ..
            })
        ));
        assert!(matches!(
            parse_cli_args_from(&s(&["connect", "--h2", "--h2-verify", "-4"])).unwrap(),
            ParsedCommand::Connect(ConnectArgs {
                h2: true,
                h2_verify: true,
                ipv4: true,
                ..
            })
        ));
        assert!(matches!(
            parse_cli_args_from(&s(&["connect", "--proton", "NL", "--h2"])).unwrap(),
            ParsedCommand::Connect(ConnectArgs {
                proton: true,
                h2: true,
                proton_country: Some(ref cc),
                ..
            }) if cc == "NL"
        ));
        assert!(matches!(
            parse_cli_args_from(&s(&["connect", "--proton", "-6"])).unwrap(),
            ParsedCommand::Connect(ConnectArgs {
                proton: true,
                ipv6: true,
                proton_country: None,
                ..
            })
        ));
        assert!(parse_cli_args_from(&s(&["connect"])).is_err());
        assert!(parse_cli_args_from(&s(&["connect", "-4", "-6"])).is_err());
        assert!(parse_cli_args_from(&s(&["connect", "--unknown-flag"])).is_err());
        assert!(parse_cli_args_from(&s(&["connect", "--mtu", "abc"])).is_err());
        assert!(parse_cli_args_from(&s(&["connect", "-e", "1.2.3.4:443"])).is_err());
        assert!(parse_cli_args_from(&s(&["connect", "--warp-endpoint", "1.2.3.4:443"])).is_err());
        // TURN CLI validation: rejected for WARP / chained modes, accepted for --proton and --wg-conf (including bare --turn)
        assert!(parse_cli_args_from(&s(&["connect", "--wg", "--turn", "141.101.90.1:443"])).is_err());
        assert!(parse_cli_args_from(&s(&["connect", "--h2", "--proton", "--turn", "141.101.90.1:443"])).is_err());
        assert!(matches!(
            parse_cli_args_from(&s(&["connect", "--proton", "NL", "--turn"])).unwrap(),
            ParsedCommand::Connect(ConnectArgs {
                proton: true,
                turn: true,
                turn_server: None,
                ..
            })
        ));
        // --ws validation: only allowed with standalone --h2
        assert!(parse_cli_args_from(&s(&["connect", "--h3", "--ws", "vless://11111111-1111-1111-1111-111111111111@w.example.com:443?type=ws"])).is_err());
        assert!(parse_cli_args_from(&s(&["connect", "--h2", "--ws-domains", "d.txt"])).is_err());
        assert!(matches!(
            parse_cli_args_from(&s(&[
                "connect",
                "--h2",
                "--ws",
                "vless://11111111-1111-1111-1111-111111111111@w.example.com:443?type=ws",
                "--ws-domains",
                "domains.txt"
            ]))
            .unwrap(),
            ParsedCommand::Connect(ConnectArgs {
                h2: true,
                ws: true,
                ws_uri: Some(_),
                ws_domains: Some(ref d),
                ..
            }) if d == "domains.txt"
        ));
        assert!(matches!(
            parse_cli_args_from(&s(&["connect", "--h2", "--ws", "--ws-country", "us"])).unwrap(),
            ParsedCommand::Connect(ConnectArgs {
                h2: true,
                ws: true,
                ws_uri: None,
                ws_country: Some(ref cc),
                ..
            }) if cc == "us"
        ));
        assert!(matches!(
            parse_cli_args_from(&s(&["connect", "--ws-country", "list"])).unwrap(),
            ParsedCommand::Connect(ConnectArgs {
                ws_country: Some(ref cc),
                ..
            }) if cc == "list"
        ));
        assert!(matches!(parse_cli_args_from(&s(&[])).unwrap(), ParsedCommand::Menu));
        assert!(matches!(parse_cli_args_from(&s(&["menu"])).unwrap(), ParsedCommand::Menu));
        assert!(parse_cli_args_from(&s(&["connect", "--h2", "--ws-country", "fl"])).is_err());
        assert!(matches!(
            parse_cli_args_from(&s(&[
                "connect",
                "--proton",
                "NL",
                "--turn",
                "141.101.90.1:443",
                "--turn-proto",
                "tls",
                "--turn-user",
                "u1",
                "--turn-pass",
                "p1"
            ]))
            .unwrap(),
            ParsedCommand::Connect(ConnectArgs {
                proton: true,
                turn_server: Some(ref srv),
                turn_proto: Some(crate::turn::TurnProto::Tls),
                turn_user: Some(ref u),
                turn_pass: Some(ref p),
                ..
            }) if srv == "141.101.90.1:443" && u == "u1" && p == "p1"
        ));
        assert!(matches!(
            parse_cli_args_from(&s(&[
                "proton",
                "login",
                "--user",
                "alice@proton.me",
                "--pass",
                "s3cr3t pass",
                "--totp",
                "123456"
            ]))
            .unwrap(),
            ParsedCommand::Proton {
                ref sub,
                user: Some(ref u),
                pass: Some(ref p),
                totp: Some(ref t),
                ..
            } if sub == "login" && u == "alice@proton.me" && p == "s3cr3t pass" && t == "123456"
        ));
    }
}
