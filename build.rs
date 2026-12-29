fn main() {
    println!("cargo:rerun-if-changed=assets/warp-lite.manifest");
    println!("cargo:rerun-if-changed=assets/warp-lite.rc");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    if target_env == "msvc" {
        let manifest_path = std::path::Path::new(&manifest_dir)
            .join("assets")
            .join("warp-lite.manifest");
        println!("cargo:rustc-link-arg-bin=warp-lite=/MANIFESTUAC:NO");
        println!("cargo:rustc-link-arg-bin=warp-lite=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bin=warp-lite=/MANIFESTINPUT:{}",
            manifest_path.display()
        );
    } else {
        let out_dir = std::env::var("OUT_DIR").unwrap();
        let rc_path = std::path::Path::new(&manifest_dir)
            .join("assets")
            .join("warp-lite.rc");
        let obj_path = std::path::Path::new(&out_dir).join("warp-lite-res.o");
        let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
        let windres = if target_arch == "aarch64" {
            "aarch64-w64-mingw32-windres"
        } else {
            "x86_64-w64-mingw32-windres"
        };
        let status = std::process::Command::new(windres)
            .args([
                rc_path.to_str().unwrap(),
                "-O",
                "coff",
                "-o",
                obj_path.to_str().unwrap(),
            ])
            .status()
            .expect("failed to invoke windres for Windows UAC manifest");
        assert!(status.success(), "windres failed with status {status}");
        println!("cargo:rustc-link-arg={}", obj_path.display());
    }
}
