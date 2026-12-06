//! One TausVPN at a time. A second instance would run the start-up cleanup and tear down the
//! first one's tunnel, so it must stop before it touches anything.

/// Machine-wide, so a second user session is refused too.
const NAME: &str = r"Global\TausVPN-4435a63e-967e-46ef-9c94-b1b424caecf9";

/// Holds the mutex until dropped (or the process ends).
pub struct Guard(#[cfg(windows)] windows::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for Guard {
    fn drop(&mut self) {
        // SAFETY: a handle this guard owns, closed once.
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

/// `None` if another instance holds the mutex.
pub fn acquire() -> Option<Guard> {
    acquire_named(NAME)
}

#[cfg(windows)]
fn acquire_named(name: &str) -> Option<Guard> {
    use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError};
    use windows::Win32::System::Threading::CreateMutexW;
    use windows::core::HSTRING;

    // SAFETY: plain FFI; the name outlives the call.
    let handle = unsafe { CreateMutexW(None, false, &HSTRING::from(name)) };
    // An error other than "exists" (access denied, ...) also means the name is taken by someone
    // else's object: refuse rather than run unguarded.
    let handle = handle.ok()?;
    // SAFETY: read straight after the call that sets it.
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        // SAFETY: the extra handle to the existing mutex, closed once.
        unsafe {
            let _ = CloseHandle(handle);
        }
        return None;
    }
    Some(Guard(handle))
}

#[cfg(not(windows))]
fn acquire_named(_: &str) -> Option<Guard> {
    Some(Guard())
}

/// A short native message; the app has no window yet.
#[cfg(windows)]
pub fn tell_running() {
    use windows::Win32::UI::WindowsAndMessaging::{MB_ICONINFORMATION, MB_OK, MB_SETFOREGROUND, MessageBoxW};
    use windows::core::w;

    // SAFETY: plain FFI with static strings.
    unsafe {
        MessageBoxW(None, w!("TausVPN is already running."), w!("TausVPN"), MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND);
    }
}

#[cfg(not(windows))]
pub fn tell_running() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_is_global_with_a_guid() {
        let guid = NAME.strip_prefix(r"Global\TausVPN-").expect("prefix");
        let parts: Vec<_> = guid.split('-').map(str::len).collect();
        assert_eq!(parts, [8, 4, 4, 4, 12]);
        assert!(guid.chars().all(|c| c == '-' || c.is_ascii_hexdigit()));
    }

    #[cfg(windows)]
    #[test]
    fn second_acquire_is_refused_until_the_first_drops() {
        let name = format!(r"Local\TausVPN-test-{}", std::process::id());
        let first = acquire_named(&name).expect("first");
        assert!(acquire_named(&name).is_none());
        drop(first);
        assert!(acquire_named(&name).is_some());
    }
}
