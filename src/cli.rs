use anyhow::{Result, bail};
use clap::{Args, Parser, Subcommand};
use std::path::Path;

use crate::{config, register};

#[derive(Parser)]
#[command(
    name = "warp-lite",
    version,
    about = "Lightweight Cloudflare WARP client (MASQUE H3/H2 & WireGuard)",
    after_help = "Examples:\n  warp-lite connect\n  warp-lite connect --h2 --insecure -e [2606:4700:103::2]:443\n  warp-lite connect --h2 --wg-conf wg0.conf --insecure -e [2606:4700:103::2]:443\n  warp-lite connect --h2 --wg-conf wg0.conf --roam --insecure -e [2606:4700:103::2]:443\n  warp-lite connect --h2 --wg-conf wg0.conf --wg --insecure -e [2606:4700:103::2]:443\n  warp-lite connect --h2 --wg-conf wg0.conf --wg --warp-endpoint [2606:4700:d0::a29f:c005]:2408 --insecure -e [2606:4700:103::2]:443\n  warp-lite connect --h2 --wg-conf wg0.conf --h3 --warp-endpoint [2606:4700:103::2]:8443 --insecure -e [2606:4700:103::2]:443\n  warp-lite connect --wg\n  warp-lite connect --wg --wg-legacy\n  warp-lite connect --wg-conf wg0.conf\n  warp-lite connect --mtu 1400 --ipv6\n  warp-lite register --force"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Connect to the Cloudflare WARP tunnel (default)
    Connect(ConnectArgs),
    /// Register new MASQUE and WireGuard device profiles in config.json
    Register {
        /// Overwrite an existing config.json file
        #[arg(short, long)]
        force: bool,
    },
    /// Remove the existing config.json file
    Reset,
}

/// Holds parsed CLI options for establishing a tunnel connection.
#[derive(Args)]
pub struct ConnectArgs {
    /// Override the endpoint address (IPv4, IPv6, IPv4:PORT, or [IPv6]:PORT)
    #[arg(short, long, value_name = "IP[:PORT]")]
    pub endpoint: Option<String>,
    /// Use the IPv6 endpoint from config.json when --endpoint is not set
    #[arg(short = '6', long)]
    pub ipv6: bool,
    /// Use HTTP/2 over TCP + BoringSSL instead of QUIC/HTTP3
    #[arg(long)]
    pub h2: bool,
    /// Use WireGuard (boringtun) with the WARP profile in config.json
    #[arg(long)]
    pub wg: bool,
    /// Use legacy standard WireGuard framing (0x01..0x04) instead of 0xC0 WARP stealth
    #[arg(long)]
    pub wg_legacy: bool,
    /// Use WireGuard (boringtun) with a standard .conf file
    #[arg(long, value_name = "PATH")]
    pub wg_conf: Option<String>,
    /// Skip endpoint SPKI public key pinning in HTTP/2 mode
    #[arg(long)]
    pub insecure: bool,
    /// Disable Post-Quantum key exchange (H3/H2 TLS) and advertise pq-enabled: false
    #[arg(long)]
    pub no_pq: bool,
    /// Handshake through H2 first, then roam directly onto OS UDP and close H2 (Mode 4)
    #[arg(long)]
    pub roam: bool,
    /// Migrate WARP QUIC/HTTP3 handshake over H2 + WG .conf, then switch directly to OS UDP (Mode 3 H3)
    #[arg(long)]
    pub h3: bool,
    /// Override the WARP WireGuard/H3 endpoint in 3-tunnel roaming/migration mode (IPv4:PORT or [IPv6]:PORT)
    #[arg(long, value_name = "IP[:PORT]")]
    pub warp_endpoint: Option<String>,
    /// Set and persist a custom TLS SNI hostname (applies to H2, H3, and chaining modes; use `reset` to restore default)
    #[arg(long, value_name = "HOSTNAME")]
    pub sni: Option<String>,
    /// Set the TUN interface MTU (576..=9000); defaults to .conf MTU or 1280
    #[arg(long, value_parser = clap::value_parser!(u16).range(576..=9000))]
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
            warp_endpoint: None,
            sni: None,
            mtu: None,
        }
    }
}

/// Parses CLI arguments, executes `reset` or `register` if requested, and returns `ConnectArgs` for `connect`.
pub async fn handle_cli(config_path: &str) -> Result<Option<ConnectArgs>> {
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Reset) => {
            reset_config(config_path)?;
            Ok(None)
        }
        Some(Commands::Register { force }) => {
            register_device(config_path, force).await?;
            Ok(None)
        }
        Some(Commands::Connect(args)) => Ok(Some(args)),
        None => Ok(Some(ConnectArgs::default())),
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
