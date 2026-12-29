use crate::error::{Context, Result};
use crate::bail;
#[cfg(unix)]
use std::os::unix::io::RawFd;
use std::sync::Mutex;
use tun_rs::AsyncDevice;
#[cfg(not(target_os = "android"))]
use tun_rs::DeviceBuilder;

pub const TUN_MTU: u16 = 1280;
pub const TUN_NAME: &str = "warp0";

static ACTIVE_TUN_NAME: Mutex<Option<String>> = Mutex::new(None);

/// Returns the actual OS interface name of the last created TUN device (e.g. `utun4` on macOS, `warp0` on Windows/Linux).
#[allow(dead_code)]
pub fn active_tun_name() -> String {
    ACTIVE_TUN_NAME
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_else(|| TUN_NAME.to_string())
}

/// Creates and configures a cross-platform async TUN interface with optional IPv4/IPv6 addresses and custom MTU.
pub fn create_tun_device_with_mtu(
    ipv4: Option<&str>,
    ipv6: Option<&str>,
    mtu: u16,
) -> Result<AsyncDevice> {
    if ipv4.is_none() && ipv6.is_none() {
        bail!("at least one of IPv4 or IPv6 address must be configured for TUN device");
    }

    #[cfg(target_os = "android")]
    {
        let fd = crate::platform::android::take_tun_fd()
            .ok_or_else(|| crate::anyhow!("missing Android VpnService tun_fd"))?;
        let dev = unsafe { AsyncDevice::from_fd(fd) }
            .context("failed to attach tun-rs AsyncDevice to Android VpnService tun_fd")?;
        let actual_name = "tun0".to_string();
        if let Ok(mut guard) = ACTIVE_TUN_NAME.lock() {
            *guard = Some(actual_name.clone());
        }
        println!(
            "[TUN] Attached Android VpnService fd={fd} (`{actual_name}`, IPv4: {}, IPv6: {}, MTU: {mtu})",
            ipv4.unwrap_or("none"),
            ipv6.unwrap_or("none"),
        );
        Ok(dev)
    }

    #[cfg(not(target_os = "android"))]
    {
        let mut builder = DeviceBuilder::new().mtu(mtu);
        #[cfg(not(target_os = "macos"))]
        {
            builder = builder.name(TUN_NAME);
        }
        if let Some(v4) = ipv4 {
            builder = builder.ipv4(v4, 32, None);
        }
        if let Some(v6) = ipv6 {
            builder = builder.ipv6(v6, 128);
        }

        let dev = builder
            .build_async()
            .context("failed to create TUN device (make sure you run with sudo/CAP_NET_ADMIN)")?;

        let actual_name = dev.name().unwrap_or_else(|_| TUN_NAME.to_string());
        if let Ok(mut guard) = ACTIVE_TUN_NAME.lock() {
            *guard = Some(actual_name.clone());
        }

        println!(
            "[TUN] Created interface `{}` (IPv4: {}, IPv6: {}, MTU: {})",
            actual_name,
            ipv4.unwrap_or("none"),
            ipv6.unwrap_or("none"),
            mtu
        );

        Ok(dev)
    }
}

/// Wraps an externally owned Unix/Android `VpnService` file descriptor into an async TUN device.
#[cfg(unix)]
#[allow(dead_code)]
pub unsafe fn create_tun_from_fd(raw_fd: RawFd) -> Result<AsyncDevice> {
    let dev = unsafe { AsyncDevice::from_fd(raw_fd) }
        .context("failed to wrap TUN file descriptor into AsyncDevice")?;
    Ok(dev)
}
