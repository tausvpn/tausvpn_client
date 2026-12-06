//! Finding and vetting `wireguard.dll` before the tunnel crate loads it.
//!
//! The DLL is taken from the directory of the running executable only, by absolute path. It
//! is loaded into a process that runs as administrator and drives a kernel driver, so two
//! independent checks must both pass: its SHA-256 is the vendored one, and its Authenticode
//! signature is valid and made by WireGuard LLC. The file is held open with writes and
//! deletes denied from before the first check until the caller drops [`Verified`], so it
//! cannot be swapped between the checks and the load.
//!
//! Revocation is not checked: the check is offline by design, and the pinned hash already
//! names the one binary that is accepted.

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// SHA-256 of the vendored amd64 WireGuardNT `wireguard.dll`
/// (`tausvpn_tunnel/vendor/wireguard-nt/README.md`). Bump it with the vendored file.
pub const WIREGUARD_DLL_SHA256: &str = "b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3";

/// The only acceptable signer.
const SIGNER: &str = "WireGuard LLC";

const DLL: &str = "wireguard.dll";

#[derive(Debug, PartialEq, Eq)]
pub enum DriverError {
    Missing,
    /// Not the pinned file.
    Altered,
    /// `WinVerifyTrust` refused it; the status is kept for support.
    Unsigned(i32),
    /// Validly signed, by someone else. The name is made printable.
    Signer(String),
    Io(String),
}

impl fmt::Display for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const REINSTALL: &str = "Reinstall TausVPN.";
        match self {
            Self::Missing => write!(f, "TausVPN's network driver (wireguard.dll) is missing. {REINSTALL}"),
            Self::Altered => write!(f, "TausVPN's network driver is not the expected version, so it was not loaded. {REINSTALL}"),
            Self::Unsigned(status) => {
                write!(f, "TausVPN's network driver has no valid signature (status {status:#x}), so it was not loaded. {REINSTALL}")
            }
            Self::Signer(name) => {
                write!(f, "TausVPN's network driver is signed by \"{name}\", not {SIGNER}, so it was not loaded. {REINSTALL}")
            }
            Self::Io(why) => write!(f, "Could not read TausVPN's network driver: {why}"),
        }
    }
}

/// A vetted driver. Keep it alive until the tunnel crate has loaded `path`.
#[derive(Debug)]
pub struct Verified {
    pub path: PathBuf,
    _lock: File,
}

/// Whether `bytes` is the file `pin` (lowercase hex SHA-256) names.
pub fn matches_pin(bytes: &[u8], pin: &str) -> bool {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect::<String>() == pin
}

fn is_signer(name: &str) -> bool {
    name == SIGNER
}

/// `wireguard.dll` beside the running executable, checked.
pub fn verify() -> Result<Verified, DriverError> {
    let exe = std::env::current_exe().map_err(|e| DriverError::Io(e.to_string()))?;
    verify_at(&exe.with_file_name(DLL), WIREGUARD_DLL_SHA256)
}

fn verify_at(path: &Path, pin: &str) -> Result<Verified, DriverError> {
    let mut lock = open_locked(path)?;
    let mut bytes = Vec::new();
    lock.read_to_end(&mut bytes).map_err(|e| DriverError::Io(e.to_string()))?;
    if !matches_pin(&bytes, pin) {
        return Err(DriverError::Altered);
    }
    signature::check(path)?;
    Ok(Verified { path: path.to_path_buf(), _lock: lock })
}

/// Opens for reading with other writers and deleters kept out (`FILE_SHARE_READ` only).
fn open_locked(path: &Path) -> Result<File, DriverError> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::share_mode(&mut options, 1);
    options.open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => DriverError::Missing,
        _ => DriverError::Io(e.to_string()),
    })
}

#[cfg(windows)]
mod signature {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use windows::Win32::Foundation::{HWND, INVALID_HANDLE_VALUE};
    use windows::Win32::Security::Cryptography::{CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW};
    use windows::Win32::Security::WinTrust::*;
    use windows::core::PCWSTR;

    use super::{DriverError, is_signer};

    pub fn check(path: &Path) -> Result<(), DriverError> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut file = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(wide.as_ptr()),
            ..Default::default()
        };
        let mut data = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
            ..Default::default()
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let window = HWND(INVALID_HANDLE_VALUE.0); // no UI
        // SAFETY: `data`, `file` and `wide` outlive both calls; the state opened by VERIFY is
        // closed below on every path, and the name is read before that.
        unsafe {
            let status = WinVerifyTrust(window, &mut action, (&raw mut data).cast());
            let result = if status == 0 { signer(&data) } else { Err(DriverError::Unsigned(status)) };
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(window, &mut action, (&raw mut data).cast());
            result
        }
    }

    /// The leaf certificate's name, from the open verification state.
    unsafe fn signer(data: &WINTRUST_DATA) -> Result<(), DriverError> {
        // SAFETY: the pointers come from the trust provider for a state that is still open.
        let cert = unsafe {
            let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
            let signer = if provider.is_null() { std::ptr::null_mut() } else { WTHelperGetProvSignerFromChain(provider, 0, false, 0) };
            let cert = if signer.is_null() { std::ptr::null_mut() } else { WTHelperGetProvCertFromChain(signer, 0) };
            if cert.is_null() || (*cert).pCert.is_null() {
                return Err(DriverError::Unsigned(-1));
            }
            (*cert).pCert
        };
        let mut name = [0u16; 256];
        // SAFETY: `cert` is a live certificate context and `name` is a valid buffer.
        let len = unsafe { CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut name)) } as usize;
        let name = String::from_utf16_lossy(&name[..len.saturating_sub(1)]);
        if is_signer(&name) {
            Ok(())
        } else {
            Err(DriverError::Signer(name.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').take(40).collect()))
        }
    }
}

/// Elsewhere there is no WireGuardNT to load.
#[cfg(not(windows))]
mod signature {
    pub fn check(_: &std::path::Path) -> Result<(), super::DriverError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SHA-256 of "abc", a standard test vector.
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn the_pin_is_a_sha256_in_lowercase_hex() {
        assert_eq!(WIREGUARD_DLL_SHA256.len(), 64);
        assert!(WIREGUARD_DLL_SHA256.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    }

    #[test]
    fn only_the_pinned_bytes_match() {
        assert!(matches_pin(b"abc", ABC));
        assert!(!matches_pin(b"abd", ABC));
        assert!(!matches_pin(b"", ABC));
        assert!(!matches_pin(b"abc", &ABC.to_uppercase()), "the pin is lowercase");
        assert!(!matches_pin(b"abc", &ABC[..62]));
        assert!(!matches_pin(b"abc", ""));
        assert!(!matches_pin(b"abc", &format!("{ABC}00")));
    }

    #[test]
    fn only_wireguard_llc_signs() {
        assert!(is_signer("WireGuard LLC"));
        for other in ["wireguard llc", "WireGuard LLC ", "WireGuard", "Evil WireGuard LLC", ""] {
            assert!(!is_signer(other), "{other:?}");
        }
    }

    #[test]
    fn a_missing_or_altered_file_is_refused_before_anything_loads() {
        let dir = std::env::temp_dir().join(format!("taus-driver-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dll = dir.join(DLL);
        assert_eq!(verify_at(&dll, ABC).unwrap_err(), DriverError::Missing);
        std::fs::write(&dll, b"abd").unwrap();
        assert_eq!(verify_at(&dll, ABC).unwrap_err(), DriverError::Altered);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Runs the real `WinVerifyTrust` on the vendored file. Loads nothing.
    #[test]
    #[cfg(all(windows, target_arch = "x86_64"))]
    #[ignore = "needs the official wireguard.dll, see tausvpn_tunnel/vendor/wireguard-nt/README.md"]
    fn the_vendored_driver_passes_both_checks() {
        let dll = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tausvpn_tunnel/vendor/wireguard-nt/amd64").join(DLL);
        let verified = verify_at(&dll.canonicalize().unwrap(), WIREGUARD_DLL_SHA256).unwrap();
        assert!(verified.path.is_absolute());
    }

    #[test]
    fn every_refusal_says_to_reinstall_or_why() {
        for e in [DriverError::Missing, DriverError::Altered, DriverError::Unsigned(-1), DriverError::Signer("X".into())] {
            assert!(e.to_string().contains("Reinstall TausVPN."), "{e}");
        }
    }
}
