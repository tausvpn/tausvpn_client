//! What 0.2.x left behind: a `WireGuardTunnel$taus` service (from `wireguard.exe
//! /installtunnelservice`) and `taus.conf` with that session's private key. Removed at start.
//! The service is stopped and deleted through the service API, so WireGuard for Windows need
//! not be installed.

use std::path::Path;

/// Stops and deletes the old tunnel service, then deletes `taus.conf` in `dir`.
/// Safe to call when there is neither.
pub fn remove(dir: &Path) -> Result<(), String> {
    let service = service::remove();
    // The key is deleted even if the service could not be stopped.
    let conf = remove_conf(&dir.join("taus.conf"));
    service.and(conf)
}

fn remove_conf(path: &Path) -> Result<(), String> {
    if !crate::tunnel::check_plain(path)? {
        return Ok(());
    }
    std::fs::remove_file(path).map_err(|e| format!("Could not remove the old {}: {e}", path.display()))
}

#[cfg(windows)]
mod service {
    use std::time::{Duration, Instant};

    use windows::Win32::System::Services::*;
    use windows::core::w;

    const DELETE: u32 = 0x0001_0000;
    const DOES_NOT_EXIST: i32 = 0x8007_0424u32 as i32; // HRESULT of ERROR_SERVICE_DOES_NOT_EXIST
    const STOP_WAIT: Duration = Duration::from_secs(15);

    /// Closes the handle on every path.
    struct Handle(SC_HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: a handle this guard owns, closed once.
            let _ = unsafe { CloseServiceHandle(self.0) };
        }
    }

    pub fn remove() -> Result<(), String> {
        let fail = |what: &str, e: windows::core::Error| format!("Could not {what} the old WireGuard tunnel service: {e}");
        // SAFETY: plain service-control calls with handles owned by `Handle`.
        unsafe {
            let manager = Handle(OpenSCManagerW(None, None, SC_MANAGER_CONNECT).map_err(|e| fail("reach", e))?);
            let service = match OpenServiceW(manager.0, w!("WireGuardTunnel$taus"), SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE) {
                Ok(service) => Handle(service),
                Err(e) if e.code().0 == DOES_NOT_EXIST => return Ok(()),
                Err(e) => return Err(fail("open", e)),
            };
            let mut status = SERVICE_STATUS::default();
            // Refused when it is not running: only the wait below matters.
            let _ = ControlService(service.0, SERVICE_CONTROL_STOP, &mut status);
            let deadline = Instant::now() + STOP_WAIT;
            while QueryServiceStatus(service.0, &mut status).is_ok() && status.dwCurrentState != SERVICE_STOPPED {
                if Instant::now() > deadline {
                    return Err("The old WireGuard tunnel service did not stop. Restart the computer.".into());
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            DeleteService(service.0).map_err(|e| fail("delete", e))
        }
    }
}

#[cfg(not(windows))]
mod service {
    pub fn remove() -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_old_conf_is_deleted_and_its_absence_is_fine() {
        let dir = std::env::temp_dir().join(format!("taus-legacy-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("taus.conf");
        std::fs::write(&conf, "PrivateKey = x").unwrap();
        remove_conf(&conf).unwrap();
        assert!(!conf.exists());
        remove_conf(&conf).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
