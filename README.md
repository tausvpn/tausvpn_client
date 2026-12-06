# tausvpn_client

The TausVPN app for Windows 10/11 (x86_64): a small GUI (iced) that connects to and disconnects from an exit.

- The account is a 20-digit number kept in `account.json` under `%APPDATA%\TausVPN`; there is no email or password. The app asks the account service (`https://api.tausvpn.net`) for the paid-until date and for short-lived signed tickets (`src/account.rs`).
- The exit list is fetched signed (Ed25519 and ML-DSA-65) and verified against the keys in `src/exits.rs`; a list older than the last accepted one is refused.
- A connect makes a fresh WireGuard key pair in memory, registers the public key with the exit over a pinned certificate using a ticket, and hands the result to `taus_tunnel` (WireGuardNT). The private key and tickets never touch disk and are zeroized or dropped with the process. Disconnect removes the public key from the exit (`src/tunnel.rs`).
- `src/main.rs` holds state and logic; `src/ui/` only draws.

The official `wireguard.dll` is not in this repository: after you download it as described in `tausvpn_tunnel/vendor/wireguard-nt/README.md`, `build.rs` copies it next to the executable, and the app refuses any other file. Release builds ask for administrator rights (the WireGuardNT adapter and routes need them).

---

## About this source release

The Windows app: connect and disconnect, account number and tickets, exit list.

Part of TausVPN's source release: a snapshot of the released source, without history, under GPL-3.0-only (see `LICENSE`). The repositories are meant to sit side by side (relative `path` dependencies): `git clone` all of them into one folder. Deployment configuration, provider tooling and secrets are not published. Source: https://github.com/tausvpn/tausvpn_client

### Build

On Windows (MSVC toolchain): `cargo build --release --locked`. `build.rs` copies the pinned `wireguard.dll` from `../tausvpn_tunnel`.

### Verify a release

- A release is `https://download.tausvpn.net/latest.json` plus the files it lists. It is a JSON envelope `{manifest, sig, sig_pq}`: `manifest` and both signatures are base64url without padding, the public keys in the code are standard base64. Both signatures cover the exact manifest bytes: Ed25519 (`sig`, `verify_strict`) and ML-DSA-65 / FIPS 204 (`sig_pq`, context `tausvpn/release-manifest/v1`). Both must verify, each against one of the embedded keys. The manifest lists every file with its size and SHA-256.
- Release public keys: `RELEASE_KEYS` (Ed25519) and `RELEASE_PQ_KEYS` (ML-DSA-65), two each (primary and backup), in `tausvpn_installer/src/lib.rs`. Verification code: `tausvp_library/taus_library/src/release.rs` and `pq.rs`.
- The signed exit list uses the same two algorithms with context `tausvpn/exit-list/v1`; its keys are `LIST_KEYS` and `LIST_PQ_KEYS` in `tausvpn_client/src/exits.rs` and `tausvpn_service/src/exits.rs`.
- Check a download yourself, no secret needed: in `tausvpn_installer`, `cargo run --release --locked --features tool --bin release -- verify latest.json --file TausVPN.exe=PATH`. It verifies both signatures with the embedded keys, prints the manifest and compares each given file's SHA-256 with the manifest.
- The setup program `TausVPN-setup.exe` is not listed in the manifest (it is what fetches it). Its SHA-256 is on the download page and in `SHA256SUMS` next to it. Those are not signed yet: they only tell you the file you got is the one that was published, not who published it.
- The Linux `.deb` is not published yet.
- Builds are not reproducible yet. Compare the hash of the file you downloaded with the manifest, not with a build of your own.

### Additional permission (GPL-3.0 section 7)

As an additional permission under section 7 of the GNU GPL version 3: you may combine this program with WireGuard LLC's unmodified `wireguard.dll` (WireGuardNT), used only through the functions declared in `wireguard.h`, and convey the combined work, and you may distribute that `wireguard.dll` alongside it under its own licence. The Corresponding Source for the combination need not include `wireguard.dll`. The same text is in `NOTICE`.

### Security

Report vulnerabilities to support@tausvpn.net (see `SECURITY.md`).
