#[cfg(target_os = "android")]
pub mod jni;

use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, Ordering};
use std::sync::{Mutex, OnceLock};
use tokio::sync::Notify;

static ANDROID_TUN_FD: AtomicI32 = AtomicI32::new(-1);
static ANDROID_RUNNING: AtomicBool = AtomicBool::new(false);
static ANDROID_DATA_DIR: Mutex<Option<String>> = Mutex::new(None);
static ANDROID_LAST_ERROR: Mutex<Option<String>> = Mutex::new(None);
static PROTECT_FN_PTR: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(core::ptr::null_mut());
static STOP_NOTIFY: OnceLock<Notify> = OnceLock::new();

/// Stores the last Android tunnel error for UI retrieval.
pub fn set_last_error(err: Option<String>) {
    if let Ok(mut guard) = ANDROID_LAST_ERROR.lock() {
        *guard = err;
    }
}

/// Returns the last Android tunnel error, if any.
pub fn last_error() -> Option<String> {
    ANDROID_LAST_ERROR.lock().ok().and_then(|g| g.clone())
}

fn stop_notify() -> &'static Notify {
    STOP_NOTIFY.get_or_init(Notify::new)
}

/// Requests graceful shutdown of the active tunnel on Android.
pub fn request_stop() {
    stop_notify().notify_waiters();
}

/// Waits until `request_stop()` is called from the Android VpnService.
pub async fn wait_for_stop() {
    stop_notify().notified().await;
}

/// C callback signature provided by the Android VpnService layer to call `VpnService.protect(fd)`.
pub type ProtectSocketFn = extern "C" fn(fd: i32) -> i32;

/// Registers the `VpnService.protect(fd)` callback from the Android host.
pub fn register_protect_fn(cb: ProtectSocketFn) {
    PROTECT_FN_PTR.store(cb as *mut core::ffi::c_void, Ordering::Release);
}

/// Calls the registered Android `VpnService.protect(fd)` callback if present.
pub fn protect_raw_fd(fd: RawFd) -> bool {
    let ptr = PROTECT_FN_PTR.load(Ordering::Acquire);
    if ptr.is_null() {
        return true;
    }
    let cb: ProtectSocketFn = unsafe { core::mem::transmute(ptr) };
    cb(fd) != 0
}

/// Stores the `tun_fd` obtained from `android.net.VpnService.Builder.establish().detachFd()`.
pub fn set_tun_fd(fd: RawFd) {
    ANDROID_TUN_FD.store(fd, Ordering::Release);
}

/// Takes and clears the pending Android `tun_fd` so `tun_dev` attaches `tun-rs` to it.
pub fn take_tun_fd() -> Option<RawFd> {
    let fd = ANDROID_TUN_FD.swap(-1, Ordering::AcqRel);
    if fd >= 0 { Some(fd) } else { None }
}

/// Sets the app-private working directory (`Context.filesDir`) and changes CWD there
/// so `config.json`, `endpoints.json`, `proton.json`, `turn.json`, and `ws.json` persist cleanly.
pub fn set_data_dir(dir: &str) -> std::io::Result<()> {
    if let Ok(mut guard) = ANDROID_DATA_DIR.lock() {
        *guard = Some(dir.to_string());
    }
    std::env::set_current_dir(dir)
}

/// Returns the configured Android data directory, if set.
pub fn data_dir() -> Option<String> {
    ANDROID_DATA_DIR.lock().ok().and_then(|g| g.clone())
}

/// Marks whether the Android tunnel loop is currently active.
pub fn set_running(running: bool) {
    ANDROID_RUNNING.store(running, Ordering::Release);
}

/// Returns `true` while the Android tunnel loop is active.
pub fn is_running() -> bool {
    ANDROID_RUNNING.load(Ordering::Acquire)
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" fn mock_protect(fd: i32) -> i32 {
        if fd == 42 { 1 } else { 0 }
    }

    #[test]
    fn tun_fd_set_and_take_is_oneshot() {
        set_tun_fd(77);
        assert_eq!(take_tun_fd(), Some(77));
        assert_eq!(take_tun_fd(), None);
    }

    #[test]
    fn protect_raw_fd_invokes_registered_callback() {
        register_protect_fn(mock_protect);
        assert!(protect_raw_fd(42));
        assert!(!protect_raw_fd(99));
    }

    #[tokio::test]
    async fn request_stop_wakes_wait_for_stop() {
        let waiter = tokio::spawn(wait_for_stop());
        tokio::task::yield_now().await;
        request_stop();
        tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
            .await
            .expect("wait_for_stop timed out")
            .expect("waiter task panicked");
    }
}
