#[cfg(any(target_os = "android", test))]
#[allow(dead_code)]
pub mod android;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(windows)]
pub mod windows;

/// Protects an outbound socket FD via `VpnService.protect` on Android (no-op elsewhere).
#[cfg(target_os = "android")]
pub fn protect_socket<T: std::os::unix::io::AsRawFd>(sock: &T) {
    let _ = android::protect_raw_fd(sock.as_raw_fd());
}

/// Protects an outbound socket FD via `VpnService.protect` on Android (no-op elsewhere).
#[cfg(not(target_os = "android"))]
pub fn protect_socket<T>(_sock: &T) {}

/// Waits for Ctrl+C on desktop, or either Ctrl+C or `android::request_stop()` on Android.
pub async fn wait_for_shutdown() {
    #[cfg(target_os = "android")]
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = android::wait_for_stop() => {}
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Raises Windows multimedia timer resolution to 1ms for accurate sleep/pacing,
/// restoring it on drop. No-op on non-Windows targets.
pub struct TimerResolutionGuard {
    #[cfg(windows)]
    active: bool,
}

impl TimerResolutionGuard {
    pub fn new() -> Self {
        #[cfg(windows)]
        {
            #[link(name = "winmm")]
            unsafe extern "system" {
                fn timeBeginPeriod(uPeriod: u32) -> u32;
            }
            let active = unsafe { timeBeginPeriod(1) == 0 };
            Self { active }
        }
        #[cfg(not(windows))]
        {
            Self {}
        }
    }
}

impl Drop for TimerResolutionGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        if self.active {
            #[link(name = "winmm")]
            unsafe extern "system" {
                fn timeEndPeriod(uPeriod: u32) -> u32;
            }
            unsafe {
                timeEndPeriod(1);
            }
        }
    }
}
