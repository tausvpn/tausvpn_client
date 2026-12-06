//! Other VPN adapters that are up. Their firewalls can block our UDP to the exit, so the
//! home screen says so before the user connects. Advice only, never a reason to refuse.

/// An up network adapter, as far as this check cares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adapter {
    pub name: String,
    pub description: String,
}

/// Our own adapter, named by the tunnel crate.
const OURS: &str = "taus";

/// Lowercase fragments of the names VPN adapters go by.
const MARKERS: &[&str] = &["mullvad", "wireguard", "wintun", "tap-windows", "openvpn", "nordlynx", "proton"];

/// The note to show for the first other VPN among the up `adapters`, if any.
pub fn warning(adapters: &[Adapter]) -> Option<String> {
    let other = adapters.iter().find(|a| {
        let (name, desc) = (a.name.to_lowercase(), a.description.to_lowercase());
        name != OURS && MARKERS.iter().any(|m| name.contains(m) || desc.contains(m))
    })?;
    // Shown, so only plain characters of a plausible length.
    let name: String = other.name.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').take(32).collect();
    Some(format!("Another VPN is on ({name}). Turn it off first, or TausVPN may not connect."))
}

/// The adapters that are up right now.
#[cfg(windows)]
pub fn up() -> Vec<Adapter> {
    use windows::Win32::NetworkManagement::IpHelper::{GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH};
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    // u64 elements keep the buffer aligned for the structs the call writes into it.
    let mut buf = vec![0u64; 4096];
    for _ in 0..3 {
        let mut size = (buf.len() * 8) as u32;
        // SAFETY: `buf` is at least `size` bytes and 8-aligned.
        let status = unsafe { GetAdaptersAddresses(0, flags, None, Some(buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()), &mut size) };
        match status {
            0 => {
                let mut out = Vec::new();
                let mut next = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
                // SAFETY: on success the buffer holds a linked list of valid entries, whose
                // strings point into the same buffer and end in NUL.
                while let Some(a) = unsafe { next.as_ref() } {
                    if a.OperStatus == IfOperStatusUp {
                        let text = |p: windows::core::PWSTR| if p.is_null() { String::new() } else { unsafe { p.to_string() }.unwrap_or_default() };
                        out.push(Adapter { name: text(a.FriendlyName), description: text(a.Description) });
                    }
                    next = a.Next;
                }
                return out;
            }
            111 => buf.resize((size as usize).div_ceil(8) + 64, 0), // ERROR_BUFFER_OVERFLOW
            _ => break,
        }
    }
    Vec::new()
}

#[cfg(not(windows))]
pub fn up() -> Vec<Adapter> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(name: &str, description: &str) -> Adapter {
        Adapter { name: name.into(), description: description.into() }
    }

    #[test]
    fn ordinary_adapters_give_no_warning() {
        assert_eq!(warning(&[]), None);
        assert_eq!(warning(&[a("Ethernet", "Intel(R) Ethernet Connection"), a("Wi-Fi", "Realtek 8822CE")]), None);
    }

    #[test]
    fn our_own_adapter_is_not_another_vpn() {
        assert_eq!(warning(&[a("taus", "WireGuard Tunnel"), a("Taus", "Wintun Userspace Tunnel")]), None);
    }

    #[test]
    fn other_vpns_are_named() {
        let w = warning(&[a("Ethernet", "Intel"), a("Mullvad", "Mullvad Tunnel")]).unwrap();
        assert_eq!(w, "Another VPN is on (Mullvad). Turn it off first, or TausVPN may not connect.");
        for (n, d) in [("Local Area Connection 2", "TAP-Windows Adapter V9"), ("wg0", "WireGuard Tunnel"), ("x", "Wintun Userspace Tunnel"), ("OpenVPN Data Channel Offload", "")] {
            assert!(warning(&[a(n, d)]).is_some(), "{n}");
        }
    }

    #[test]
    fn the_shown_name_is_plain_and_short() {
        let w = warning(&[a("Mullvad\u{202e}\n", &"x".repeat(100)), a(&format!("openvpn{}", "y".repeat(80)), "")]).unwrap();
        assert!(w.starts_with("Another VPN is on (Mullvad)."), "{w}");
        let w = warning(&[a(&format!("openvpn{}", "y".repeat(80)), "")]).unwrap();
        assert!(w.len() < 120);
    }
}
