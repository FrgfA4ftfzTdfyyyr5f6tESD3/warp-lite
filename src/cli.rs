use crate::error::Result;
use crate::{anyhow, bail};
use std::path::Path;

use crate::{config, register, scan};

const HELP_TEXT: &str = "\
Lightweight Cloudflare WARP client (MASQUE H3/H2 & WireGuard)

Usage: warp-lite [COMMAND] [OPTIONS]

Commands:
  connect      Connect to the Cloudflare WARP tunnel (default)
  register     Register new MASQUE and WireGuard device profiles in config.json
  refresh      Fetch latest endpoints, peer keys, and policy via GET /v0/reg/{id}
  rotate-keys  Rotate P-256 and X25519 keys in-place via PATCH /v0/reg/{id}
  scan         Scan Cloudflare Anycast endpoints for H2/TLS and/or WireGuard 0xC0
  proton       Manage Proton VPN session (login, servers) without external tools
  reset        Delete device registrations on Cloudflare and remove config.json

Options (connect):
  -e, --endpoint <IP[:PORT]>       Override endpoint address
  -4, --ipv4                       Force IPv4 endpoint (ignore saved IPv6 endpoint)
  -6, --ipv6                       Force IPv6 endpoint (ignore saved IPv4 endpoint)
      --h2                         Use HTTP/2 over TCP + BoringSSL
      --wg                         Use WireGuard (WARP 0xC0)
      --wg-legacy                  Use legacy WireGuard framing (0x01..0x04)
      --wg-conf <PATH>             Use WireGuard with a standard .conf file
      --proton                     Use saved Proton VPN session (proton.json) as WireGuard hop
      --proton-country <CC>        Select Proton exit country code (e.g. NL, US, JP)
      --proton-server <NAME>       Select specific Proton server (e.g. NL-FREE#15)
      --insecure                   Skip endpoint SPKI public key pinning in H2
      --no-pq                      Disable Post-Quantum key exchange
      --roam                       Mode 4: H2 -> WG .conf -> direct OS UDP
      --h3                         Mode 3: H2 -> WG .conf -> WARP H3 -> direct OS UDP
      --nat64                      Chain H2 -> NAT64 -> WARP (WG or H3)
      --nat64-prefix <IDX|CIDR>    Select NAT64 provider index (1..6) or /96 prefix
      --nat64-test                 Benchmark all NAT64 providers and print working ones
      --warp-endpoint <IP[:PORT]>  Override WARP endpoint in 3-tunnel mode
      --sni <HOSTNAME>             Set and persist custom TLS SNI hostname
      --cover-file <PATH>          Replay Protocol 19 (.hex/.bin) cover on direct UDP
      --mtu <576..=9000>           Set TUN interface MTU
  -h, --help                       Print help
  -V, --version                    Print version

Options (register / refresh / rotate-keys / reset):
  -f, --force                      Overwrite an existing config.json file (register)
  -6, --ipv6                       Connect to api.cloudflareclient.com over IPv6
      --api-ip <IP>                Connect to a specific API IP instead of DNS
      --local-only                 Only delete local config.json without API DELETE (reset)

Options (scan):
  -4, --ipv4                       Scan IPv4 Anycast ranges only (default: both IPv4 & IPv6)
  -6, --ipv6                       Scan IPv6 Anycast ranges only (default: both IPv4 & IPv6)
      --h2                         Scan MASQUE H2/TLS endpoints (default)
      --wg                         Scan WireGuard 0xC0 endpoints
      --all                        Scan both H2/TLS and WireGuard 0xC0 endpoints
      --limit <N>                  Maximum candidate endpoints per protocol (default: 40)
      --save                       Save fastest H2 endpoint to config.json

Examples:
  warp-lite connect
  warp-lite connect --h2 --insecure -e [2606:4700:103::2]:443
  warp-lite connect --h2 --wg-conf wg0.conf --wg --insecure -e [2606:4700:103::2]:443
  warp-lite register --force
  warp-lite refresh -6
  warp-lite rotate-keys
  warp-lite scan --all --save";

/// Holds parsed CLI options for establishing a tunnel connection.
pub struct ConnectArgs {
    pub endpoint: Option<String>,
    pub ipv4: bool,
    pub ipv6: bool,
    pub h2: bool,
    pub wg: bool,
    pub wg_legacy: bool,
    pub wg_conf: Option<String>,
    pub proton: bool,
    pub proton_country: Option<String>,
    pub proton_server: Option<String>,
    pub insecure: bool,
    pub no_pq: bool,
    pub roam: bool,
    pub h3: bool,
    pub nat64: bool,
    pub nat64_prefix: Option<String>,
    pub nat64_test: bool,
    pub warp_endpoint: Option<String>,
    pub sni: Option<String>,
    pub cover_file: Option<String>,
    pub mtu: Option<u16>,
}

impl Default for ConnectArgs {
    /// Returns default `connect` options with `mtu` unset.
    fn default() -> Self {
        Self {
            endpoint: None,
            ipv4: false,
            ipv6: false,
            h2: false,
            h3: false,
            wg: false,
            wg_legacy: false,
            wg_conf: None,
            proton: false,
            proton_country: None,
            proton_server: None,
            insecure: false,
            no_pq: false,
            roam: false,
            nat64: false,
            nat64_prefix: None,
            nat64_test: false,
            warp_endpoint: None,
            sni: None,
            cover_file: None,
            mtu: None,
        }
    }
}

enum ParsedCommand {
    Help,
    Version,
    Reset {
        target: register::ApiTarget,
        local_only: bool,
    },
    Register {
        force: bool,
        target: register::ApiTarget,
    },
    Refresh {
        target: register::ApiTarget,
    },
    RotateKeys {
        target: register::ApiTarget,
    },
    Scan(scan::ScanArgs),
    Proton {
        sub: String,
        country: Option<String>,
        server: Option<String>,
        free_only: bool,
        refresh: bool,
        local_only: bool,
        family: crate::providers::proton::ApiFamily,
        api_ip: Option<String>,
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

fn parse_cli_args_from(raw: &[String]) -> Result<ParsedCommand> {
    if raw.is_empty() {
        return Ok(ParsedCommand::Connect(ConnectArgs::default()));
    }

    let mut idx = 0usize;
    let first = raw[0].as_str();
    match first {
        "-h" | "--help" => return Ok(ParsedCommand::Help),
        "-V" | "--version" => return Ok(ParsedCommand::Version),
        "reset" => {
            let mut target = register::ApiTarget::default();
            let mut local_only = false;
            let mut i = 1usize;
            while i < raw.len() {
                let token = raw[i].as_str();
                let (flag, inline_val) = match token.split_once('=') {
                    Some((k, v)) if k.starts_with("--") => (k, Some(v)),
                    _ => (token, None),
                };
                match flag {
                    "-h" | "--help" => return Ok(ParsedCommand::Help),
                    "-6" | "--ipv6" => target.use_v6 = true,
                    "--api-ip" => {
                        target.api_ip = Some(next_arg_value(&raw, &mut i, inline_val, flag)?);
                    }
                    "--local-only" => local_only = true,
                    other => bail!("unexpected argument '{other}' for `reset`"),
                }
                i += 1;
            }
            return Ok(ParsedCommand::Reset { target, local_only });
        }
        "register" => {
            let mut force = false;
            let mut target = register::ApiTarget::default();
            let mut i = 1usize;
            while i < raw.len() {
                let token = raw[i].as_str();
                let (flag, inline_val) = match token.split_once('=') {
                    Some((k, v)) if k.starts_with("--") => (k, Some(v)),
                    _ => (token, None),
                };
                match flag {
                    "-f" | "--force" => force = true,
                    "-6" | "--ipv6" => target.use_v6 = true,
                    "--api-ip" => {
                        target.api_ip = Some(next_arg_value(&raw, &mut i, inline_val, flag)?);
                    }
                    "-h" | "--help" => return Ok(ParsedCommand::Help),
                    other => bail!("unexpected argument '{other}' for `register`"),
                }
                i += 1;
            }
            return Ok(ParsedCommand::Register { force, target });
        }
        "refresh" => {
            let target = parse_api_target_args(&raw[1..], "refresh")?;
            return Ok(match target {
                Some(t) => ParsedCommand::Refresh { target: t },
                None => ParsedCommand::Help,
            });
        }
        "rotate-keys" => {
            let target = parse_api_target_args(&raw[1..], "rotate-keys")?;
            return Ok(match target {
                Some(t) => ParsedCommand::RotateKeys { target: t },
                None => ParsedCommand::Help,
            });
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
                    "-4" | "--ipv4" => sargs.family = scan::ScanFamily::V4,
                    "-6" | "--ipv6" => sargs.family = scan::ScanFamily::V6,
                    "--h2" => sargs.proto = scan::ScanProto::H2,
                    "--wg" => sargs.proto = scan::ScanProto::Wg,
                    "--all" => sargs.proto = scan::ScanProto::All,
                    "--save" => sargs.save = true,
                    "--limit" => {
                        let s = next_arg_value(&raw, &mut i, inline_val, flag)?;
                        sargs.limit = s.parse().map_err(|_| anyhow!("invalid --limit '{s}'"))?;
                    }
                    other => bail!("unexpected argument '{other}' for `scan`"),
                }
                i += 1;
            }
            return Ok(ParsedCommand::Scan(sargs));
        }
        "proton" => {
            if raw.len() < 2 {
                bail!("usage: warp-lite proton <login|servers|select|resolve-v6|logout> [OPTIONS]");
            }
            let sub = raw[1].clone();
            if sub != "login"
                && sub != "servers"
                && sub != "select"
                && sub != "resolve-v6"
                && sub != "logout"
            {
                bail!(
                    "unknown proton subcommand '{sub}' (expected `login`, `servers`, `select`, `resolve-v6`, or `logout`)"
                );
            }
            let mut country = None;
            let mut server = None;
            let mut free_only = false;
            let mut refresh = false;
            let mut local_only = false;
            let mut family = crate::providers::proton::ApiFamily::Auto;
            let mut api_ip = None;
            let mut i = 2usize;
            while i < raw.len() {
                let token = raw[i].as_str();
                let (flag, inline_val) = match token.split_once('=') {
                    Some((k, v)) if k.starts_with("--") => (k, Some(v)),
                    _ => (token, None),
                };
                match flag {
                    "-h" | "--help" => return Ok(ParsedCommand::Help),
                    "--country" | "-c" => {
                        country = Some(next_arg_value(&raw, &mut i, inline_val, flag)?);
                    }
                    "--server" | "-s" => {
                        server = Some(next_arg_value(&raw, &mut i, inline_val, flag)?);
                    }
                    "--free" => free_only = true,
                    "--refresh" => refresh = true,
                    "--local-only" => local_only = true,
                    "-4" | "--ipv4" => family = crate::providers::proton::ApiFamily::V4Only,
                    "-6" | "--ipv6" => family = crate::providers::proton::ApiFamily::V6Only,
                    "--api-ip" => {
                        api_ip = Some(next_arg_value(&raw, &mut i, inline_val, flag)?);
                    }
                    other
                        if !other.starts_with('-')
                            && (sub == "servers" || sub == "select" || sub == "resolve-v6")
                            && country.is_none() =>
                    {
                        country = Some(other.to_string());
                    }
                    other => bail!("unexpected argument '{other}' for `proton {sub}`"),
                }
                i += 1;
            }
            return Ok(ParsedCommand::Proton {
                sub,
                country,
                server,
                free_only,
                refresh,
                local_only,
                family,
                api_ip,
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
            "-e" | "--endpoint" => {
                out.endpoint = Some(next_arg_value(&raw, &mut idx, inline_val, flag)?);
            }
            "-4" | "--ipv4" => out.ipv4 = true,
            "-6" | "--ipv6" => out.ipv6 = true,
            "--h2" => out.h2 = true,
            "--wg" => out.wg = true,
            "--wg-legacy" => out.wg_legacy = true,
            "--wg-conf" => {
                out.wg_conf = Some(next_arg_value(&raw, &mut idx, inline_val, flag)?);
            }
            "--proton" => out.proton = true,
            "--proton-country" => {
                out.proton = true;
                out.proton_country = Some(next_arg_value(&raw, &mut idx, inline_val, flag)?);
            }
            "--proton-server" => {
                out.proton = true;
                out.proton_server = Some(next_arg_value(&raw, &mut idx, inline_val, flag)?);
            }
            "--insecure" => out.insecure = true,
            "--no-pq" => out.no_pq = true,
            "--roam" => out.roam = true,
            "--h3" => out.h3 = true,
            "--nat64" => out.nat64 = true,
            "--nat64-prefix" => {
                out.nat64_prefix = Some(next_arg_value(&raw, &mut idx, inline_val, flag)?);
            }
            "--nat64-test" => out.nat64_test = true,
            "--warp-endpoint" => {
                out.warp_endpoint = Some(next_arg_value(&raw, &mut idx, inline_val, flag)?);
            }
            "--sni" => {
                out.sni = Some(next_arg_value(&raw, &mut idx, inline_val, flag)?);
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

    Ok(ParsedCommand::Connect(out))
}

/// Parses CLI arguments, executes `reset` or `register` if requested, and returns `ConnectArgs` for `connect`.
pub async fn handle_cli(config_path: &str) -> Result<Option<ConnectArgs>> {
    match parse_cli_args()? {
        ParsedCommand::Help => {
            println!("{HELP_TEXT}");
            Ok(None)
        }
        ParsedCommand::Version => {
            println!("warp-lite {}", env!("CARGO_PKG_VERSION"));
            Ok(None)
        }
        ParsedCommand::Reset { target, local_only } => {
            reset_config(config_path, &target, local_only).await?;
            Ok(None)
        }
        ParsedCommand::Register { force, target } => {
            register_device(config_path, force, &target).await?;
            Ok(None)
        }
        ParsedCommand::Refresh { target } => {
            refresh_config(config_path, &target).await?;
            Ok(None)
        }
        ParsedCommand::RotateKeys { target } => {
            rotate_keys(config_path, &target).await?;
            Ok(None)
        }
        ParsedCommand::Scan(sargs) => {
            scan::run_scan(config_path, sargs).await?;
            Ok(None)
        }
        ParsedCommand::Proton {
            sub,
            country,
            server,
            free_only,
            refresh,
            local_only,
            family,
            api_ip,
        } => {
            match sub.as_str() {
                "login" => {
                    crate::providers::proton::run_proton_login(
                        country.as_deref(),
                        free_only,
                        family,
                        api_ip.as_deref(),
                    )
                    .await?;
                }
                "servers" => {
                    crate::providers::proton::run_proton_servers(
                        country.as_deref(),
                        free_only,
                        refresh,
                        family,
                        api_ip.as_deref(),
                    )
                    .await?;
                }
                "resolve-v6" => {
                    crate::providers::proton::run_proton_resolve_v6(
                        country.as_deref(),
                        refresh,
                    )
                    .await?;
                }
                "select" => {
                    crate::providers::proton::run_proton_select(
                        country.as_deref(),
                        server.as_deref(),
                        free_only,
                        refresh,
                        family,
                        api_ip.as_deref(),
                    )
                    .await?;
                }
                "logout" => {
                    crate::providers::proton::run_proton_logout(
                        local_only,
                        family,
                        api_ip.as_deref(),
                    )
                    .await?;
                }
                _ => unreachable!(),
            }
            Ok(None)
        }
        ParsedCommand::Connect(args) => Ok(Some(args)),
    }
}

fn parse_api_target_args(args: &[String], cmd: &str) -> Result<Option<register::ApiTarget>> {
    let mut target = register::ApiTarget::default();
    let mut i = 0usize;
    while i < args.len() {
        let token = args[i].as_str();
        let (flag, inline_val) = match token.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (token, None),
        };
        match flag {
            "-h" | "--help" => return Ok(None),
            "-6" | "--ipv6" => target.use_v6 = true,
            "--api-ip" => {
                target.api_ip = Some(next_arg_value(args, &mut i, inline_val, flag)?);
            }
            other => bail!("unexpected argument '{other}' for `{cmd}`"),
        }
        i += 1;
    }
    Ok(Some(target))
}

/// Removes an existing configuration file and optionally deregisters its devices on Cloudflare.
async fn reset_config(
    config_path: &str,
    target: &register::ApiTarget,
    local_only: bool,
) -> Result<()> {
    if !Path::new(config_path).exists() {
        println!("[CLI] No existing {config_path} found.");
        return Ok(());
    }

    if !local_only {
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
                    match register::delete_device(id, tok, target).await {
                        Ok(()) => println!("[RESET] Deleted {label} device {id} on Cloudflare."),
                        Err(err) => eprintln!("[RESET] Warning: failed to delete {label} {id}: {err}"),
                    }
                }
            }
        }
    }

    std::fs::remove_file(config_path)?;
    println!("[CLI] Removed {config_path}.");
    Ok(())
}

/// Registers new MASQUE and WireGuard WARP profiles via `/v0/reg` and saves them into `config_path`.
async fn register_device(
    config_path: &str,
    force: bool,
    target: &register::ApiTarget,
) -> Result<()> {
    if Path::new(config_path).exists() && !force {
        bail!("{config_path} already exists. Use `register --force` to overwrite it.");
    }

    println!("[REGISTER] Registering MASQUE profile via /v0/reg (secp256r1)...");
    let (priv_key_der, pub_key_der) = register::generate_ec_keypair()?;
    let account = register::register_masque("PC", "en_US", &pub_key_der, None, target).await?;
    let mut new_cfg =
        config::Config::from_account_data(&account, &account.token, &priv_key_der)?;

    println!("[REGISTER] Creating independent WireGuard registration via /v0/reg...");
    match register::register_wireguard("PC", "en_US", None, target).await {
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
    match register_masque_profile(target).await {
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

async fn register_masque_profile(target: &register::ApiTarget) -> Result<config::Config> {
    let (priv_key_der, pub_key_der) = register::generate_ec_keypair()?;
    let account = register::register_masque("PC", "en_US", &pub_key_der, None, target).await?;
    config::Config::from_account_data(&account, &account.token, &priv_key_der)
}

/// Refreshes endpoints, peer keys, and tunnel IPs from `GET /v0/reg/{id}`.
async fn refresh_config(config_path: &str, target: &register::ApiTarget) -> Result<()> {
    let mut cfg = config::Config::load_from_file(config_path)?;

    println!("[REFRESH] Fetching MASQUE config via GET /v0/reg/{}...", cfg.id);
    let main_acc = register::get_device(&cfg.id, &cfg.access_token, target).await?;
    cfg.update_from_account_data(&main_acc)?;
    println!(
        "[REFRESH] MASQUE endpoints: v4={}, v6={}, ports={:?}",
        cfg.endpoint_v4, cfg.endpoint_v6, cfg.endpoint_ports
    );

    if let Some(ref mut wg) = cfg.wireguard {
        match register::get_device(&wg.id, &wg.access_token, target).await {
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
        match register::get_device(&qm.id, &qm.access_token, target).await {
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
async fn rotate_keys(config_path: &str, target: &register::ApiTarget) -> Result<()> {
    let mut cfg = config::Config::load_from_file(config_path)?;

    println!("[ROTATE] Rotating MASQUE P-256 key via PATCH /v0/reg/{}...", cfg.id);
    let (new_priv_der, new_pub_der) = register::generate_ec_keypair()?;
    let main_acc =
        register::rotate_masque_key(&cfg.id, &cfg.access_token, &new_pub_der, target).await?;
    cfg.private_key = crate::util::b64_encode(&new_priv_der);
    cfg.update_from_account_data(&main_acc)?;
    println!("[ROTATE] MASQUE key rotated successfully.");

    if let Some(ref mut wg) = cfg.wireguard {
        let (new_wg_priv, new_wg_pub) = register::generate_wg_keypair();
        match register::rotate_wireguard_key(&wg.id, &wg.access_token, &new_wg_pub, target).await {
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
        match register::rotate_masque_key(&qm.id, &qm.access_token, &qm_pub, target).await {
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
            "-e",
            "[2606:4700:103::2]:443",
            "--insecure",
        ]))
        .unwrap();
        match cmd {
            ParsedCommand::Connect(c) => {
                assert!(c.h2 && c.h3 && c.insecure);
                assert_eq!(c.sni.as_deref(), Some("chatgpt.com"));
                assert_eq!(c.mtu, Some(1280));
                assert_eq!(c.endpoint.as_deref(), Some("[2606:4700:103::2]:443"));
                assert_eq!(c.wg_conf.as_deref(), Some("test.conf"));
            }
            _ => panic!("expected Connect"),
        }

        assert!(matches!(
            parse_cli_args_from(&s(&["register", "--force", "-6"])).unwrap(),
            ParsedCommand::Register {
                force: true,
                target: register::ApiTarget { use_v6: true, .. }
            }
        ));
        assert!(matches!(
            parse_cli_args_from(&s(&["refresh", "--api-ip", "162.159.198.2"])).unwrap(),
            ParsedCommand::Refresh {
                target: register::ApiTarget { api_ip: Some(_), .. }
            }
        ));
        assert!(matches!(
            parse_cli_args_from(&s(&["rotate-keys"])).unwrap(),
            ParsedCommand::RotateKeys { .. }
        ));
        assert!(matches!(
            parse_cli_args_from(&s(&["scan", "--all", "--save", "-6", "--limit", "12"])).unwrap(),
            ParsedCommand::Scan(scan::ScanArgs {
                proto: scan::ScanProto::All,
                family: scan::ScanFamily::V6,
                limit: 12,
                save: true,
                ..
            })
        ));
        assert!(matches!(
            parse_cli_args_from(&s(&["scan", "--wg", "-4"])).unwrap(),
            ParsedCommand::Scan(scan::ScanArgs {
                proto: scan::ScanProto::Wg,
                family: scan::ScanFamily::V4,
                ..
            })
        ));
        assert!(matches!(
            parse_cli_args_from(&s(&["reset", "--local-only"])).unwrap(),
            ParsedCommand::Reset { local_only: true, .. }
        ));
        assert!(matches!(
            parse_cli_args_from(&s(&["connect", "-4", "--h2"])).unwrap(),
            ParsedCommand::Connect(ConnectArgs {
                ipv4: true,
                ipv6: false,
                h2: true,
                ..
            })
        ));
        assert!(parse_cli_args_from(&s(&["connect", "-4", "-6"])).is_err());
        assert!(parse_cli_args_from(&s(&["connect", "--unknown-flag"])).is_err());
        assert!(parse_cli_args_from(&s(&["connect", "--mtu", "abc"])).is_err());
        assert!(parse_cli_args_from(&s(&["connect", "-e"])).is_err());
    }
}
