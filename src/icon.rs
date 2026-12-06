//! The window icon, decoded from the 48 px entry of the `.ico` files (an uncompressed 32-bit DIB).

use iced::window::{Icon, icon};

const IDLE: &[u8] = include_bytes!("../assets/taus.ico");
const CONNECTED: &[u8] = include_bytes!("../assets/taus-connected.ico");
const SIZE: u32 = 48;

/// The icon for the current state: amber foot while the tunnel is up.
pub fn window(connected: bool) -> Option<Icon> {
    let (width, rgba) = rgba(if connected { CONNECTED } else { IDLE }, SIZE)?;
    icon::from_rgba(rgba, width, width).ok()
}

/// The large icon (taskbar button, Alt-Tab) for the app's window. winit sets the small one only,
/// so those fall back to the class icon, which is empty for a winit window.
#[cfg(windows)]
pub fn set_big(connected: bool) {
    use std::sync::OnceLock;
    use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
    use windows::Win32::System::Threading::GetCurrentProcessId;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateIcon, EnumWindows, GetClassNameW, GetWindowThreadProcessId, ICON_BIG, PostMessageW, WM_SETICON,
    };
    use windows::core::BOOL;

    // Made once and kept for the life of the process: the window keeps pointing at them.
    static ICONS: OnceLock<[isize; 2]> = OnceLock::new();
    let icons = ICONS.get_or_init(|| {
        [IDLE, CONNECTED].map(|ico| {
            let Some((n, rgba)) = rgba(ico, SIZE) else { return 0 };
            let xor: Vec<u8> = rgba.as_chunks::<4>().0.iter().flat_map(|p| [p[2], p[1], p[0], p[3]]).collect();
            let mask = vec![0u8; (n * n / 8) as usize];
            // SAFETY: both buffers match the n x n, 32-bit size given.
            unsafe { CreateIcon(None, n as i32, n as i32, 1, 32, mask.as_ptr(), xor.as_ptr()) }.map_or(0, |h| h.0 as isize)
        })
    });
    let icon = icons[usize::from(connected)];
    if icon == 0 {
        return;
    }
    struct Find { pid: u32, icon: isize }
    unsafe extern "system" fn each(hwnd: HWND, lparam: LPARAM) -> BOOL {
        // SAFETY: `lparam` is the `Find` on the caller's stack, alive during EnumWindows.
        let find = unsafe { &*(lparam.0 as *const Find) };
        let mut pid = 0;
        let mut class = [0u16; 32];
        // SAFETY: plain FFI on a window handle EnumWindows gave us.
        unsafe {
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
            if pid != find.pid {
                return true.into();
            }
            let len = GetClassNameW(hwnd, &mut class).max(0) as usize;
            if is_winit_class(&class[..len]) {
                let _ = PostMessageW(Some(hwnd), WM_SETICON, WPARAM(ICON_BIG as usize), LPARAM(find.icon));
            }
        }
        true.into()
    }
    // SAFETY: `find` outlives the call.
    unsafe {
        let find = Find { pid: GetCurrentProcessId(), icon };
        let _ = EnumWindows(Some(each), LPARAM(&find as *const Find as isize));
    }
}

/// winit's window class. Matched by class, never by title: `GetWindowTextW` on our own window
/// sends `WM_GETTEXT` to the window's thread, which deadlocks while that thread waits on `update`.
#[cfg(windows)]
fn is_winit_class(class: &[u16]) -> bool {
    class.iter().copied().eq("Window Class".encode_utf16())
}

#[cfg(not(windows))]
pub fn set_big(_: bool) {}

/// RGBA, top-down, of the `size` x `size` BMP entry in `ico`.
fn rgba(ico: &[u8], size: u32) -> Option<(u32, Vec<u8>)> {
    let u32_at = |at: usize| ico.get(at..at + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize);
    let count = usize::from(u16::from_le_bytes(ico.get(4..6)?.try_into().ok()?));
    let entry = (0..count).map(|i| 6 + 16 * i).find(|&e| ico.get(e).is_some_and(|&w| u32::from(w) == size))?;
    // Entry: width, height, ..., bytes (at 8), offset (at 12). Then a 40-byte header, then pixels.
    let start = u32_at(entry + 12)? + 40;
    let bytes = ico.get(start..start + (size * size * 4) as usize)?;
    let row = (size * 4) as usize;
    let mut out = Vec::with_capacity(bytes.len());
    for line in bytes.chunks_exact(row).rev() {
        for px in line.as_chunks::<4>().0 {
            out.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
        }
    }
    Some((size, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn matches_only_the_winit_class() {
        let w = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
        assert!(is_winit_class(&w("Window Class")));
        assert!(!is_winit_class(&w("Default IME")));
        assert!(!is_winit_class(&w("")));
    }

    /// `set_big` must never send a synchronous message to a window of this process: it runs inside
    /// `update`, while the window's thread waits for `update`, so that would deadlock (0.3.2 hung on Connect).
    #[test]
    fn set_big_sends_no_synchronous_messages() {
        let src = include_str!("icon.rs");
        let body = &src[..src.find("#[cfg(test)]").unwrap()];
        for banned in ["SendMessageW", "GetWindowTextW"] {
            assert!(!body.replace("`GetWindowTextW`", "").contains(banned), "{banned}");
        }
    }

    #[test]
    fn decodes_both_states() {
        for (ico, foot) in [(IDLE, [0xF4, 0xEC, 0xDD, 255]), (CONNECTED, [0xF2, 0xA0, 0x3C, 255])] {
            let (n, px) = rgba(ico, SIZE).unwrap();
            let at = |x: usize, y: usize| px[(y * n as usize + x) * 4..][..4].to_vec();
            assert_eq!(at(0, 0), [0x0B, 0x0A, 0x09, 255], "background");
            assert_eq!(at(23, 20), [0xF4, 0xEC, 0xDD, 255], "stem");
            assert_eq!(at(30, 33), foot, "foot");
            assert!(window(ico == CONNECTED).is_some());
        }
    }
}
