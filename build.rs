//! Windows builds:
//! - Release builds ask for administrator rights at launch: creating the WireGuardNT adapter,
//!   its addresses and routes needs them. Debug builds (and so `cargo test`, whose binaries
//!   would otherwise refuse to start with os error 740) get no manifest; run those from an
//!   elevated shell to connect.
//! - `assets/taus.res` (built by `assets/make_icons.py`) carries the icon as resource 1, which
//!   Explorer, the Start menu and the taskbar use. It holds no manifest, so it cannot clash with
//!   the one embedded below. No resource compiler is needed to link it.
//! - The official, signed `wireguard.dll` (not in this repository, see `tausvpn_tunnel/vendor/wireguard-nt/README.md`) is copied beside the executable (`target/<profile>`)
//!   so a local run finds it. The app refuses any DLL that is not the pinned one (`driver.rs`);
//!   the installer ships the same file.

fn main() {
    #[cfg(windows)]
    windows();
    println!("cargo:rerun-if-changed=build.rs");
}

#[cfg(windows)]
fn windows() {
    use std::path::{Path, PathBuf};

    let res = Path::new(&std::env::var_os("CARGO_MANIFEST_DIR").expect("manifest dir")).join("assets/taus.res");
    println!("cargo:rerun-if-changed={}", res.display());
    if std::env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|e| e == "msvc") {
        println!("cargo:rustc-link-arg-bins={}", res.display());
    }

    if std::env::var("PROFILE").is_ok_and(|p| p == "release") {
        use embed_manifest::manifest::ExecutionLevel;
        use embed_manifest::{embed_manifest, new_manifest};
        embed_manifest(new_manifest("Taus.Vpn").requested_execution_level(ExecutionLevel::RequireAdministrator))
            .expect("embed Windows manifest");
    }

    // Only amd64 is pinned so far; other targets have to wait for their hash.
    if std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|a| a != "x86_64") {
        println!("cargo:warning=wireguard.dll is pinned for x86_64 only; not copied");
        return;
    }
    let dll = Path::new(&std::env::var_os("CARGO_MANIFEST_DIR").expect("manifest dir"))
        .join("../tausvpn_tunnel/vendor/wireguard-nt/amd64/wireguard.dll");
    if dll.exists() {
        println!("cargo:rerun-if-changed={}", dll.display());
    }
    // OUT_DIR is target/<profile>/build/<crate>-<hash>/out.
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    let build_dir = out.ancestors().find(|p| p.file_name().is_some_and(|n| n == "build")).expect("build directory");
    let profile_dir = build_dir.parent().expect("target profile directory");
    if !dll.exists() {
        println!("cargo:warning=wireguard.dll missing: see tausvpn_tunnel/vendor/wireguard-nt/README.md");
        return;
    }
    std::fs::copy(&dll, profile_dir.join("wireguard.dll")).expect("copy wireguard.dll next to the executable");
}
