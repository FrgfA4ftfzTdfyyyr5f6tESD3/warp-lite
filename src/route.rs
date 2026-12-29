#[cfg(target_os = "linux")]
pub use crate::platform::linux::route::RouteGuard;
#[cfg(target_os = "macos")]
pub use crate::platform::macos::route::RouteGuard;
#[cfg(windows)]
pub use crate::platform::windows::route::RouteGuard;

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
use std::net::IpAddr;

/// Stub route guard for Android/other targets (where VpnService owns routing).
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub struct RouteGuard;

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
impl RouteGuard {
    /// Stub route configuration for non-Windows targets.
    #[allow(dead_code)]
    pub fn apply(
        _tun_name: &str,
        _endpoint_ip: IpAddr,
        _exclude_list: &[String],
        _enable_fw: bool,
    ) -> Result<Self, String> {
        Ok(Self)
    }

    /// Stub route configuration with firewall delay for non-Windows targets.
    pub fn apply_with_fw(
        _tun_name: &str,
        _endpoint_ip: IpAddr,
        _exclude_list: &[String],
        _fw_delay_secs: Option<u64>,
    ) -> Result<Self, String> {
        Ok(Self)
    }

    /// Stub custom route configuration for non-Windows targets.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub fn apply_custom(
        _tun_name: &str,
        _endpoint_ip: IpAddr,
        _exclude_list: &[String],
        _enable_v4: bool,
        _enable_v6: bool,
        _dns_v4: &[String],
        _dns_v6: &[String],
        _fw_delay_secs: Option<u64>,
    ) -> Result<Self, String> {
        Ok(Self)
    }
}
