use crate::error::Result;
use crate::{anyhow, bail};
use std::path::Path;

use crate::{config, register};

const HELP_TEXT: &str = "\
Lightweight Cloudflare WARP client (MASQUE H3/H2 & WireGuard)

Usage: warp-lite [COMMAND] [OPTIONS]

Commands:
  connect   Connect to the Cloudflare WARP tunnel (default)
  register  Register new MASQUE and WireGuard device profiles in config.json
  reset     Remove the existing config.json file

Options (connect):
  -e, --endpoint <IP[:PORT]>       Override endpoint address
  -6, --ipv6                       Use IPv6 endpoint from config.json
      --h2                         Use HTTP/2 over TCP + BoringSSL
      --wg                         Use WireGuard (WARP 0xC0)
      --wg-legacy                  Use legacy WireGuard framing (0x01..0x04)
      --wg-conf <PATH>             Use WireGuard with a standard .conf file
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

Options (register):
  -f, --force                      Overwrite an existing config.json file

Examples:
  warp-lite connect
  warp-lite connect --h2 --insecure -e [2606:4700:103::2]:443
  warp-lite connect --h2 --wg-conf wg0.conf --insecure -e [2606:4700:103::2]:443
  warp-lite connect --h2 --wg-conf wg0.conf --roam --insecure -e [2606:4700:103::2]:443
  warp-lite connect --h2 --wg-conf wg0.conf --wg --insecure -e [2606:4700:103::2]:443
  warp-lite connect --h2 --wg-conf wg0.conf --h3 --warp-endpoint [2606:4700:103::2]:8095 --insecure -e [2606:4700:103::2]:443
  warp-lite connect --wg
  warp-lite connect --wg-conf wg0.conf
  warp-lite register --force";

/// Holds parsed CLI options for establishing a tunnel connection.
pub struct ConnectArgs {
    pub endpoint: Option<String>,
    pub ipv6: bool,
    pub h2: bool,
    pub wg: bool,
    pub wg_legacy: bool,
    pub wg_conf: Option<String>,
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
            ipv6: false,
            h2: false,
            h3: false,
            wg: false,
            wg_legacy: false,
            wg_conf: None,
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
    Reset,
    Register { force: bool },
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
            if raw.len() > 1 && matches!(raw[1].as_str(), "-h" | "--help") {
                return Ok(ParsedCommand::Help);
            }
            if raw.len() > 1 {
                bail!("unexpected argument '{}' for `reset`", raw[1]);
            }
            return Ok(ParsedCommand::Reset);
        }
        "register" => {
            let mut force = false;
            for arg in &raw[1..] {
                match arg.as_str() {
                    "-f" | "--force" => force = true,
                    "-h" | "--help" => return Ok(ParsedCommand::Help),
                    other => bail!("unexpected argument '{other}' for `register`"),
                }
            }
            return Ok(ParsedCommand::Register { force });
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
            "-6" | "--ipv6" => out.ipv6 = true,
            "--h2" => out.h2 = true,
            "--wg" => out.wg = true,
            "--wg-legacy" => out.wg_legacy = true,
            "--wg-conf" => {
                out.wg_conf = Some(next_arg_value(&raw, &mut idx, inline_val, flag)?);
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
            reset_config(config_path)?;
            Ok(None)
        }
        ParsedCommand::Register { force } => {
            register_device(config_path, force).await?;
            Ok(None)
        }
        ParsedCommand::Connect(args) => Ok(Some(args)),
    }
}

/// Removes an existing configuration file if present.
fn reset_config(config_path: &str) -> Result<()> {
    if Path::new(config_path).exists() {
        std::fs::remove_file(config_path)?;
        println!("[CLI] Removed old {config_path}.");
    } else {
        println!("[CLI] No existing {config_path} found.");
    }
    Ok(())
}

/// Registers new MASQUE and WireGuard WARP profiles and saves them into `config_path`.
async fn register_device(config_path: &str, force: bool) -> Result<()> {
    if Path::new(config_path).exists() {
        if !force {
            bail!("{config_path} already exists. Use `register --force` to overwrite it.");
        }
        std::fs::remove_file(config_path)?;
        println!("[CLI] Removed old {config_path}.");
    }

    println!("[REGISTER] Creating new WARP account...");
    let account = register::register("PC", "en_US", None).await?;
    let (priv_key_der, pub_key_der) = register::generate_ec_keypair()?;

    println!("[REGISTER] Enrolling P-256 key for MASQUE...");
    let enrolled = register::enroll_key(&account, &pub_key_der, None).await?;
    let mut new_cfg =
        config::Config::from_account_data(&enrolled, &account.token, &priv_key_der)?;

    println!("[REGISTER] Creating independent WireGuard registration...");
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
    let account = register::register("PC", "en_US", None).await?;
    let (priv_key_der, pub_key_der) = register::generate_ec_keypair()?;
    let enrolled = register::enroll_key(&account, &pub_key_der, None).await?;
    config::Config::from_account_data(&enrolled, &account.token, &priv_key_der)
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
        assert!(parse_cli_args_from(&s(&["connect", "--unknown-flag"])).is_err());
        assert!(parse_cli_args_from(&s(&["connect", "--mtu", "abc"])).is_err());
        assert!(parse_cli_args_from(&s(&["connect", "-e"])).is_err());
    }
}
