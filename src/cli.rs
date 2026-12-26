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
  proton       Manage Proton VPN session (login, sync, select, logout)
  reset        Delete device registrations on Cloudflare and remove config.json

Options (connect):
  -e, --endpoint <IP[:PORT]>       Override endpoint address
  -4, --ipv4                       Force IPv4 endpoint (ignore saved IPv6 endpoint)
  -6, --ipv6                       Force IPv6 endpoint (ignore saved IPv4 endpoint)
      --h3                         Use MASQUE HTTP/3 (QUIC) to WARP
      --h2                         Use HTTP/2 over TCP + BoringSSL to WARP
      --wg                         Use WireGuard (WARP 0xC0)
      --wg-legacy                  Use standard WireGuard framing (0x01..0x04)
      --wg-conf <PATH>             Use WireGuard with a standard .conf file
      --proton [CC]                Use Proton VPN session (random in [CC] or saved server)
      --insecure                   Skip endpoint SPKI public key pinning in H2
      --no-pq                      Disable Post-Quantum key exchange
      --roam                       Enable migration/roaming in chained modes (without it: permanent)
      --nat64 [IDX|CIDR]           Chain H2 -> NAT64 -> WARP (auto-tries all or picks 1..6/CIDR)
      --warp-endpoint <IP[:PORT]>  Override WARP endpoint in 3-tunnel mode
      --sni <HOSTNAME>             Set and persist custom TLS SNI hostname
      --cover-file <PATH>          Replay Protocol 19 (.hex/.bin) cover on direct UDP
      --mtu <576..=9000>           Set TUN interface MTU
  -h, --help                       Print help
  -V, --version                    Print version

Options (register):
  -f, --force                      Overwrite an existing config.json file

Options (scan):
      --h2                         Scan MASQUE H2/TLS endpoints (default, IPv4+IPv6)
      --wg                         Scan WireGuard 0xC0 endpoints (IPv4+IPv6)
      --all                        Scan both H2/TLS and WireGuard 0xC0 endpoints (IPv4+IPv6)
      --limit <N>                  Maximum candidate endpoints per protocol (persisted in endpoints.json)

Examples:
  warp-lite connect --h3
  warp-lite connect --h2 --insecure -e [2606:4700:103::2]:443
  warp-lite connect --h2 --proton NL --roam --insecure
  warp-lite register --force
  warp-lite refresh
  warp-lite rotate-keys
  warp-lite reset
  warp-lite scan --all --limit 60";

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
    pub insecure: bool,
    pub no_pq: bool,
    pub roam: bool,
    pub h3: bool,
    pub nat64: bool,
    pub nat64_prefix: Option<String>,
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
            insecure: false,
            no_pq: false,
            roam: false,
            nat64: false,
            nat64_prefix: None,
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
        return Ok(ParsedCommand::Help);
    }

    let mut idx = 0usize;
    let first = raw[0].as_str();
    match first {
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
            for token in raw.iter().skip(2).map(String::as_str) {
                match token {
                    "-h" | "--help" => return Ok(ParsedCommand::Help),
                    "-4" | "--ipv4" if sub == "select" => prefer_ipv6_opt = Some(false),
                    "-6" | "--ipv6" if sub == "select" => prefer_ipv6_opt = Some(true),
                    other if !other.starts_with('-') && sub == "select" && country.is_none() => {
                        country = Some(other.to_string());
                    }
                    other => bail!("unexpected argument '{other}' for `proton {sub}`"),
                }
            }
            return Ok(ParsedCommand::Proton {
                sub,
                country,
                prefer_ipv6_opt,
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
            "--insecure" => out.insecure = true,
            "--no-pq" => out.no_pq = true,
            "--roam" => out.roam = true,
            "--h3" => out.h3 = true,
            "--nat64" => {
                out.nat64 = true;
                if let Some(v) = inline_val {
                    out.nat64_prefix = Some(v.to_string());
                } else if let Some(next) = raw.get(idx + 1) {
                    if !next.starts_with('-') {
                        out.nat64_prefix = Some(next.clone());
                        idx += 1;
                    }
                }
            }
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
    if !out.h3
        && !out.h2
        && !out.wg
        && !out.wg_legacy
        && !out.proton
        && out.wg_conf.is_none()
    {
        bail!("missing protocol flag for `connect` (use --h3, --h2, --wg, --wg-legacy, --proton [CC], or --wg-conf <PATH>)");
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
        } => {
            match sub.as_str() {
                "login" => {
                    crate::providers::proton::run_proton_login().await?;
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
async fn reset_config(config_path: &str) -> Result<()> {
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
async fn register_device(config_path: &str, force: bool) -> Result<()> {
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
async fn refresh_config(config_path: &str) -> Result<()> {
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
async fn rotate_keys(config_path: &str) -> Result<()> {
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
            parse_cli_args_from(&s(&["connect", "--h3"])).unwrap(),
            ParsedCommand::Connect(ConnectArgs { h3: true, .. })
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
        assert!(matches!(
            parse_cli_args_from(&s(&["connect", "--h2", "--nat64", "2", "--wg"])).unwrap(),
            ParsedCommand::Connect(ConnectArgs {
                h2: true,
                nat64: true,
                wg: true,
                nat64_prefix: Some(ref p),
                ..
            }) if p == "2"
        ));
        assert!(matches!(
            parse_cli_args_from(&s(&["connect", "--h2", "--nat64", "--h3"])).unwrap(),
            ParsedCommand::Connect(ConnectArgs {
                h2: true,
                nat64: true,
                h3: true,
                nat64_prefix: None,
                ..
            })
        ));
        assert!(parse_cli_args_from(&s(&["connect", "--nat64-test"])).is_err());
        assert!(parse_cli_args_from(&s(&["connect"])).is_err());
        assert!(parse_cli_args_from(&s(&["connect", "-4", "-6"])).is_err());
        assert!(parse_cli_args_from(&s(&["connect", "--unknown-flag"])).is_err());
        assert!(parse_cli_args_from(&s(&["connect", "--mtu", "abc"])).is_err());
        assert!(parse_cli_args_from(&s(&["connect", "-e"])).is_err());
    }
}
