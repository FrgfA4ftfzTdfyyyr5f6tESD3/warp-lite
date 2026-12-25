use crate::error::{Context, Result};
use crate::bail;
#[cfg(unix)]
use std::os::unix::io::RawFd;
use tun_rs::{AsyncDevice, DeviceBuilder};

pub const TUN_MTU: u16 = 1280;
pub const TUN_NAME: &str = "warp0";

/// Creates and configures a cross-platform async TUN interface with optional IPv4/IPv6 addresses and custom MTU.
pub fn create_tun_device_with_mtu(
    ipv4: Option<&str>,
    ipv6: Option<&str>,
    mtu: u16,
) -> Result<AsyncDevice> {
    if ipv4.is_none() && ipv6.is_none() {
        bail!("at least one of IPv4 or IPv6 address must be configured for TUN device");
    }

    let mut builder = DeviceBuilder::new().name(TUN_NAME).mtu(mtu);
    if let Some(v4) = ipv4 {
        builder = builder.ipv4(v4, 32, None);
    }
    if let Some(v6) = ipv6 {
        builder = builder.ipv6(v6, 128);
    }

    let dev = builder
        .build_async()
        .context("failed to create TUN device (make sure you run with sudo/CAP_NET_ADMIN)")?;

    println!(
        "[TUN] Created interface `{}` (IPv4: {}, IPv6: {}, MTU: {})",
        TUN_NAME,
        ipv4.unwrap_or("none"),
        ipv6.unwrap_or("none"),
        mtu
    );

    Ok(dev)
}

/// Wraps an externally owned Unix/Android `VpnService` file descriptor into an async TUN device.
#[cfg(unix)]
#[allow(dead_code)]
pub unsafe fn create_tun_from_fd(raw_fd: RawFd) -> Result<AsyncDevice> {
    let dev = unsafe { AsyncDevice::from_fd(raw_fd) }
        .context("failed to wrap TUN file descriptor into AsyncDevice")?;
    Ok(dev)
}
