//! Pure-`std` C-ABI JNI bridge for Android (`com.warplite.app.WarpCore`).
//! Zero external `jni` crate required; uses standard JNI function table offsets.

use super::{
    is_running, last_error, register_protect_fn, request_stop, set_data_dir, set_last_error,
    set_running, set_tun_fd,
};
use crate::cli::{self, ParsedCommand};
use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Mutex, OnceLock};

unsafe extern "C" {
    fn __android_log_write(prio: c_int, tag: *const c_char, text: *const c_char) -> c_int;
    fn pipe(fds: *mut c_int) -> c_int;
    fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
}

static LOG_RING: OnceLock<Mutex<VecDeque<String>>> = OnceLock::new();
static LOG_PIPE_STARTED: AtomicBool = AtomicBool::new(false);

fn log_ring() -> &'static Mutex<VecDeque<String>> {
    LOG_RING.get_or_init(|| Mutex::new(VecDeque::with_capacity(256)))
}

fn push_android_log(line: &str) {
    let tag = CString::new("warp-lite").unwrap();
    if let Ok(cmsg) = CString::new(line) {
        unsafe {
            __android_log_write(4 /* ANDROID_LOG_INFO */, tag.as_ptr(), cmsg.as_ptr());
        }
    }
    if let Ok(mut q) = log_ring().lock() {
        if q.len() >= 200 {
            q.pop_front();
        }
        q.push_back(line.to_string());
    }
}

fn start_stdio_log_redirect() {
    if LOG_PIPE_STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    unsafe {
        let mut fds = [0 as c_int; 2];
        if pipe(fds.as_mut_ptr()) != 0 {
            return;
        }
        let read_fd = fds[0];
        let write_fd = fds[1];
        let _ = dup2(write_fd, 1); // stdout
        let _ = dup2(write_fd, 2); // stderr
        std::thread::Builder::new()
            .name("warp-logcat".into())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                let mut pending = String::new();
                loop {
                    let n = read(read_fd, buf.as_mut_ptr() as *mut c_void, buf.len());
                    if n <= 0 {
                        break;
                    }
                    let chunk = String::from_utf8_lossy(&buf[..n as usize]);
                    pending.push_str(&chunk);
                    while let Some(pos) = pending.find('\n') {
                        let line = pending[..pos].trim_end_matches('\r').to_string();
                        pending.drain(..=pos);
                        if !line.is_empty() {
                            push_android_log(&line);
                        }
                    }
                }
            })
            .ok();
    }
}

type JNIEnv = *mut *const JNINativeInterface;
type JavaVM = *mut *const JNIInvokeInterface;
type JObject = *mut c_void;
type JClass = *mut c_void;
type JString = *mut c_void;
type JMethodID = *mut c_void;
type JBoolean = u8;
type JInt = i32;

const JNI_OK: c_int = 0;

#[repr(C)]
struct JNIInvokeInterface {
    reserved0: *mut c_void,
    reserved1: *mut c_void,
    reserved2: *mut c_void,
    destroy_java_vm: *mut c_void,
    attach_current_thread:
        unsafe extern "C" fn(vm: JavaVM, penv: *mut *mut c_void, args: *mut c_void) -> c_int,
    detach_current_thread: unsafe extern "C" fn(vm: JavaVM) -> c_int,
    get_env: unsafe extern "C" fn(vm: JavaVM, penv: *mut *mut c_void, version: c_int) -> c_int,
}

/// Minimal JNIEnv function table prefix up to the methods we use.
/// Indices match the official Android NDK `jni.h` `JNINativeInterface` struct.
#[repr(C)]
struct JNINativeInterface {
    _reserved: [*mut c_void; 4],
    _get_version: *mut c_void,
    _define_class: *mut c_void,
    _find_class: *mut c_void,
    _from_reflected_method: *mut c_void,
    _from_reflected_field: *mut c_void,
    _to_reflected_method: *mut c_void,
    _get_superclass: *mut c_void,
    _is_assignable_from: *mut c_void,
    _to_reflected_field: *mut c_void,
    _throw: *mut c_void,
    _throw_new: *mut c_void,
    _exception_occurred: *mut c_void,
    _exception_describe: *mut c_void,
    _exception_clear: *mut c_void,
    _fatal_error: *mut c_void,
    _push_local_frame: *mut c_void,
    _pop_local_frame: *mut c_void,
    new_global_ref: unsafe extern "C" fn(env: JNIEnv, lobj: JObject) -> JObject, // 21
    delete_global_ref: unsafe extern "C" fn(env: JNIEnv, gref: JObject),        // 22
    _delete_local_ref: *mut c_void,
    _is_same_object: *mut c_void,
    _new_local_ref: *mut c_void,
    _ensure_local_capacity: *mut c_void,
    _alloc_object: *mut c_void,
    _new_object: *mut c_void,
    _new_object_v: *mut c_void,
    _new_object_a: *mut c_void,
    get_object_class: unsafe extern "C" fn(env: JNIEnv, obj: JObject) -> JClass, // 31
    _is_instance_of: *mut c_void,
    get_method_id: unsafe extern "C" fn(
        env: JNIEnv,
        clazz: JClass,
        name: *const c_char,
        sig: *const c_char,
    ) -> JMethodID, // 33
    _call_object_methods: [*mut c_void; 3],
    call_boolean_method: unsafe extern "C" fn(env: JNIEnv, obj: JObject, mid: JMethodID, ...) -> JBoolean, // 37
    _call_more_methods: [*mut c_void; 129], // 38..166
    new_string_utf: unsafe extern "C" fn(env: JNIEnv, utf: *const c_char) -> JString, // 167
    _get_string_utf_length: *mut c_void, // 168
    get_string_utf_chars:
        unsafe extern "C" fn(env: JNIEnv, str_: JString, is_copy: *mut JBoolean) -> *const c_char, // 169
    release_string_utf_chars:
        unsafe extern "C" fn(env: JNIEnv, str_: JString, chars: *const c_char), // 170
    _rest: [*mut c_void; 48], // 171..218
    get_java_vm: unsafe extern "C" fn(env: JNIEnv, vm: *mut JavaVM) -> c_int, // 219
}

const _: () = {
    let ptr_sz = core::mem::size_of::<*mut c_void>();
    assert!(core::mem::offset_of!(JNINativeInterface, new_global_ref) == 21 * ptr_sz);
    assert!(core::mem::offset_of!(JNINativeInterface, delete_global_ref) == 22 * ptr_sz);
    assert!(core::mem::offset_of!(JNINativeInterface, get_object_class) == 31 * ptr_sz);
    assert!(core::mem::offset_of!(JNINativeInterface, get_method_id) == 33 * ptr_sz);
    assert!(core::mem::offset_of!(JNINativeInterface, call_boolean_method) == 37 * ptr_sz);
    assert!(core::mem::offset_of!(JNINativeInterface, new_string_utf) == 167 * ptr_sz);
    assert!(core::mem::offset_of!(JNINativeInterface, get_string_utf_chars) == 169 * ptr_sz);
    assert!(core::mem::offset_of!(JNINativeInterface, release_string_utf_chars) == 170 * ptr_sz);
    assert!(core::mem::offset_of!(JNINativeInterface, get_java_vm) == 219 * ptr_sz);
};

static JAVA_VM: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static VPN_SERVICE_REF: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static PROTECT_METHOD_ID: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
static TOKIO_RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

fn runtime() -> &'static tokio::runtime::Runtime {
    TOKIO_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("failed to build Tokio runtime for Android")
    })
}

unsafe fn jstring_to_string(env: JNIEnv, s: JString) -> String {
    if s.is_null() {
        return String::new();
    }
    let funcs = unsafe { &**env };
    let chars = unsafe { (funcs.get_string_utf_chars)(env, s, core::ptr::null_mut()) };
    if chars.is_null() {
        return String::new();
    }
    let out = unsafe { CStr::from_ptr(chars) }.to_string_lossy().into_owned();
    unsafe { (funcs.release_string_utf_chars)(env, s, chars) };
    out
}

unsafe fn string_to_jstring(env: JNIEnv, s: &str) -> JString {
    let funcs = unsafe { &**env };
    let cstr = CString::new(s).unwrap_or_else(|_| CString::new("invalid string").unwrap());
    unsafe { (funcs.new_string_utf)(env, cstr.as_ptr()) }
}

extern "C" fn jni_protect_socket(fd: c_int) -> c_int {
    let vm = JAVA_VM.load(Ordering::Acquire) as JavaVM;
    let vpn_obj = VPN_SERVICE_REF.load(Ordering::Acquire);
    let mid = PROTECT_METHOD_ID.load(Ordering::Acquire);
    if vm.is_null() || vpn_obj.is_null() || mid.is_null() {
        return 1;
    }
    unsafe {
        let vm_funcs = &**vm;
        let mut raw_env: *mut c_void = core::ptr::null_mut();
        let mut attached_here = false;
        let rc = (vm_funcs.get_env)(vm, &mut raw_env, 0x00010006 /* JNI_VERSION_1_6 */);
        if rc != JNI_OK {
            if (vm_funcs.attach_current_thread)(vm, &mut raw_env, core::ptr::null_mut()) != JNI_OK {
                return 0;
            }
            attached_here = true;
        }
        let env = raw_env as JNIEnv;
        let env_funcs = &**env;
        let ok = (env_funcs.call_boolean_method)(env, vpn_obj, mid, fd);
        if attached_here {
            let _ = (vm_funcs.detach_current_thread)(vm);
        }
        c_int::from(ok != 0)
    }
}

fn split_shell_args(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    let mut has_token = false;

    for ch in raw.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            has_token = true;
            continue;
        }
        if ch == '\\' && !in_single {
            escape = true;
            has_token = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            has_token = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            has_token = true;
            continue;
        }
        if ch.is_whitespace() && !in_single && !in_double {
            if has_token {
                out.push(std::mem::take(&mut cur));
                has_token = false;
            }
            continue;
        }
        cur.push(ch);
        has_token = true;
    }
    if has_token {
        out.push(cur);
    }
    out
}

#[unsafe(no_mangle)]
pub extern "C" fn Java_com_warplite_app_WarpCore_nativeInit(
    env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    vpn_service: JObject,
) -> JInt {
    unsafe {
        let dir = jstring_to_string(env, data_dir);
        if !dir.is_empty() {
            let _ = set_data_dir(&dir);
        }
        let funcs = &**env;
        let mut vm: JavaVM = core::ptr::null_mut();
        if (funcs.get_java_vm)(env, &mut vm) == JNI_OK && !vm.is_null() {
            JAVA_VM.store(vm as *mut c_void, Ordering::Release);
        }
        if !vpn_service.is_null() {
            let old = VPN_SERVICE_REF.swap((funcs.new_global_ref)(env, vpn_service), Ordering::AcqRel);
            if !old.is_null() {
                (funcs.delete_global_ref)(env, old);
            }
            let cls = (funcs.get_object_class)(env, vpn_service);
            let name = CString::new("protect").unwrap();
            let sig = CString::new("(I)Z").unwrap();
            let mid = (funcs.get_method_id)(env, cls, name.as_ptr(), sig.as_ptr());
            PROTECT_METHOD_ID.store(mid, Ordering::Release);
            register_protect_fn(jni_protect_socket);
        }
    }
    start_stdio_log_redirect();
    let _ = runtime();
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn Java_com_warplite_app_WarpCore_nativeDrainLogs(
    env: JNIEnv,
    _class: JClass,
) -> JString {
    let joined = if let Ok(mut q) = log_ring().lock() {
        let lines: Vec<String> = q.drain(..).collect();
        lines.join("\n")
    } else {
        String::new()
    };
    unsafe { string_to_jstring(env, &joined) }
}

#[unsafe(no_mangle)]
pub extern "C" fn Java_com_warplite_app_WarpCore_nativeGetTunIps(
    env: JNIEnv,
    _class: JClass,
    args_str: JString,
) -> JString {
    let raw = unsafe { jstring_to_string(env, args_str) };
    let tokens = split_shell_args(&raw);
    let wg_conf_path = tokens
        .iter()
        .enumerate()
        .find_map(|(idx, tok)| {
            if let Some(v) = tok.strip_prefix("--wg-conf=") {
                Some(v.to_string())
            } else if tok == "--wg-conf" {
                tokens.get(idx + 1).cloned()
            } else {
                None
            }
        });
    let is_3tunnel = tokens.iter().any(|a| a == "--roam")
        && (tokens.iter().any(|a| a == "--h3") || tokens.iter().any(|a| a == "--wg"));
    let is_proton = !is_3tunnel && tokens.iter().any(|a| a == "--proton");
    let is_wg = tokens.iter().any(|a| a == "--wg" || a == "--wg-legacy");

    let (v4, v6) = if let Some(conf_path) = wg_conf_path {
        if let Ok(peer) =
            crate::wireguard::WireGuardProfile::from_conf_file(std::path::Path::new(&conf_path), None)
        {
            (
                peer.ipv4.unwrap_or_else(|| "10.2.0.2".to_string()),
                peer.ipv6.unwrap_or_else(|| "2a07:b944::2:2".to_string()),
            )
        } else {
            ("10.2.0.2".to_string(), "2a07:b944::2:2".to_string())
        }
    } else if is_proton {
        ("10.2.0.2".to_string(), "2a07:b944::2:2".to_string())
    } else if let Ok(cfg) = crate::config::Config::load_from_file(crate::CONFIG_PATH) {
        let target_cfg = if is_3tunnel {
            cfg.quic_migration.as_deref().unwrap_or(&cfg)
        } else {
            &cfg
        };
        let (raw_v4, raw_v6) = if is_wg {
            target_cfg
                .wireguard
                .as_ref()
                .map(|w| (w.ipv4.as_str(), w.ipv6.as_str()))
                .unwrap_or((target_cfg.ipv4.as_str(), target_cfg.ipv6.as_str()))
        } else {
            (target_cfg.ipv4.as_str(), target_cfg.ipv6.as_str())
        };
        let v4 = raw_v4.split('/').next().unwrap_or("172.16.0.2").trim().to_string();
        let v6 = raw_v6
            .split('/')
            .next()
            .unwrap_or("2606:4700:110:8486::2")
            .trim()
            .to_string();
        (v4, v6)
    } else {
        (
            "172.16.0.2".to_string(),
            "2606:4700:110:8486::2".to_string(),
        )
    };
    unsafe { string_to_jstring(env, &format!("{v4},{v6}")) }
}

#[unsafe(no_mangle)]
pub extern "C" fn Java_com_warplite_app_WarpCore_nativeStartTunnel(
    env: JNIEnv,
    _class: JClass,
    tun_fd: JInt,
    args_str: JString,
) -> JString {
    if is_running() {
        return unsafe { string_to_jstring(env, "tunnel is already running") };
    }
    let raw = unsafe { jstring_to_string(env, args_str) };
    let mut argv = vec!["connect".to_string()];
    argv.extend(split_shell_args(&raw));

    let connect_args = match cli::parse_cli_args_from(&argv) {
        Ok(ParsedCommand::Connect(c)) => c,
        Ok(_) => return unsafe { string_to_jstring(env, "invalid connect arguments") },
        Err(e) => return unsafe { string_to_jstring(env, &format!("{e:#}")) },
    };

    set_last_error(None);
    set_tun_fd(tun_fd);
    set_running(true);

    runtime().spawn(async move {
        let res = crate::run_connect(connect_args).await;
        if let Err(err) = res {
            eprintln!("[ANDROID] Tunnel exited with error: {err:#}");
            set_last_error(Some(format!("{err:#}")));
        }
        set_running(false);
    });

    unsafe { string_to_jstring(env, "") }
}

#[unsafe(no_mangle)]
pub extern "C" fn Java_com_warplite_app_WarpCore_nativeStopTunnel(_env: JNIEnv, _class: JClass) {
    request_stop();
}

#[unsafe(no_mangle)]
pub extern "C" fn Java_com_warplite_app_WarpCore_nativeIsRunning(_env: JNIEnv, _class: JClass) -> JBoolean {
    u8::from(is_running())
}

#[unsafe(no_mangle)]
pub extern "C" fn Java_com_warplite_app_WarpCore_nativeGetLastError(
    env: JNIEnv,
    _class: JClass,
) -> JString {
    let msg = last_error().unwrap_or_default();
    unsafe { string_to_jstring(env, &msg) }
}

#[unsafe(no_mangle)]
pub extern "C" fn Java_com_warplite_app_WarpCore_nativeRunCommand(
    env: JNIEnv,
    _class: JClass,
    cmd_str: JString,
) -> JString {
    let raw = unsafe { jstring_to_string(env, cmd_str) };
    let argv = split_shell_args(&raw);
    let parsed = match cli::parse_cli_args_from(&argv) {
        Ok(p) => p,
        Err(e) => return unsafe { string_to_jstring(env, &format!("ERROR: {e:#}")) },
    };
    let res = runtime().block_on(cli::execute_parsed_command(crate::CONFIG_PATH, parsed));
    match res {
        Ok(_) => unsafe { string_to_jstring(env, "OK") },
        Err(e) => unsafe { string_to_jstring(env, &format!("ERROR: {e:#}")) },
    }
}
