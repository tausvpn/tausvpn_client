//! Bringing the tunnel up and down. No UI here.
//!
//! A connect uses the ticket held from the account service (a new one only when there is none, it
//! has run out, the account or the exit changed, or the exit refused it), makes a new WireGuard key pair in
//! memory, registers the public half with the exit's API (authorised by the ticket), validates
//! the exit's answer and hands it to `taus_tunnel`, which drives the embedded WireGuardNT
//! driver. There is no config file: the private key lives only in the `TunnelConfig`, which is
//! zeroized once the tunnel is up, and is gone with the process. Disconnect takes the tunnel
//! down and tells the exit to forget the public key. While connected the key is registered
//! again with a fresh ticket before the old one runs out, which keeps the exit from reaping it.
//!
//! Because the key is not kept, a tunnel cannot be adopted after a restart: `cleanup` removes
//! whatever an earlier run left (a `taus` adapter, and what 0.2.x left behind).
//!
//! The one live tunnel is held here for the life of the process. Closing the app goes through
//! `disconnect`; a statics' destructor never runs, so nothing relies on `Drop` at exit.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::Deserialize;
use taus_library::api::{ApiError, PeerConfig, PeerRequest};
use taus_tunnel::{Cidr, PresharedKey, PrivateKey, TunnelConfig};
use zeroize::Zeroizing;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::account::{self, Profile, Ticket};
use crate::{driver, legacy};

/// How long `icacls` may take before it is killed.
const PROCESS_TIMEOUT: Duration = Duration::from_secs(30);

/// Seconds between WireGuard keepalives; keeps NAT mappings open.
const KEEPALIVE: u16 = 25;

/// The live tunnel, if any. Taken out for `down`.
static TUNNEL: Mutex<Option<taus_tunnel::Tunnel>> = Mutex::new(None);

fn slot() -> MutexGuard<'static, Option<taus_tunnel::Tunnel>> {
    TUNNEL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// How often a live tunnel checks whether its ticket needs renewing.
pub const REFRESH_EVERY: Duration = Duration::from_secs(300);

/// How often a live tunnel is checked for a handshake.
pub const WATCH_EVERY: Duration = Duration::from_secs(2);

/// A tunnel with no handshake this long after it came up is not reaching the exit.
const FIRST_HANDSHAKE_WITHIN: Duration = Duration::from_secs(10);

/// WireGuard rekeys every 120 s, so a handshake older than this means the exit went quiet.
const HANDSHAKE_STALE: Duration = Duration::from_secs(180);

pub const UNREACHABLE: &str = "Couldn't reach the server. Another VPN or a firewall may be blocking it.";
pub const CONNECTION_LOST: &str = "Lost the connection to the server. Another VPN or a firewall may be blocking it.";

/// What the watchdog wants done with a live tunnel.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Keep,
    /// Take it down and show this.
    TearDown(&'static str),
}

/// `up_for` is how long the tunnel has been up; `last` is its peer's last handshake.
pub fn watch(up_for: Duration, last: Option<SystemTime>, now: SystemTime) -> Verdict {
    match last {
        None if up_for > FIRST_HANDSHAKE_WITHIN => Verdict::TearDown(UNREACHABLE),
        // A clock set back counts as a fresh handshake.
        Some(t) if now.duration_since(t).is_ok_and(|age| age > HANDSHAKE_STALE) => Verdict::TearDown(CONNECTION_LOST),
        _ => Verdict::Keep,
    }
}

/// The live tunnel's last handshake. `Err` when it cannot be read; the caller keeps the tunnel.
pub async fn last_handshake() -> Result<Option<SystemTime>, String> {
    tokio::task::spawn_blocking(|| match slot().as_ref() {
        Some(tunnel) => tunnel.stats().map(|s| s.last_handshake).map_err(|e| describe(&e)),
        None => Ok(None),
    })
    .await
    .map_err(|e| format!("The tunnel task failed: {e}"))?
}

/// The live tunnel's (rx, tx) byte counters. `None` when there is no tunnel, they cannot be read,
/// or the tunnel is busy (a connect or disconnect holds it): skip that tick rather than wait.
pub async fn counters() -> Option<(u64, u64)> {
    tokio::task::spawn_blocking(|| {
        let guard = match TUNNEL.try_lock() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        guard.as_ref()?.stats().ok().map(|s| (s.rx_bytes, s.tx_bytes))
    })
    .await
    .ok()?
}

/// Renew when less than this is left on the ticket.
const REFRESH_WITHIN: u64 = 3600;

const NO_ACCOUNT: &str = "No account. Create one or enter your account number first.";

/// Where an exit's API is and the one certificate it is trusted with. It comes from the
/// signed exit list or, in debug builds only, from a developer's `config.json` (written by
/// the exit's provisioning), which overrides the list. A `token` left in an old
/// file is ignored: exits take tickets now.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Config {
    /// e.g. `https://203.0.113.7:8443`
    pub api_url: String,
    /// The exit's self-signed API certificate. The only certificate trusted.
    pub api_cert: String,
    /// Where the exit's answer must say the tunnel goes: the list's `wg_endpoint`. Only the
    /// developer override leaves it out.
    #[serde(default)]
    pub wg_endpoint: Option<String>,
}

impl Config {
    /// `host:port` of the API, for display.
    pub fn host(&self) -> &str {
        let rest = self.api_url.strip_prefix("https://").unwrap_or(&self.api_url);
        rest.split('/').next().unwrap_or(rest)
    }
}

/// An established tunnel: what disconnect needs, and what the UI shows.
#[derive(Debug, Clone)]
pub struct Session {
    pub public_key: String,
    pub address: String,
    pub endpoint: String,
    /// The exit this tunnel was made with, so disconnect reaches the same exit
    /// even if the selection changed.
    pub config: Config,
    /// The ticket that last registered the key; the exit lets only its id
    /// delete the peer.
    pub ticket: Ticket,
}

impl Session {
    /// The exit's public IP, without the port (or the brackets of an IPv6 one).
    pub fn exit_ip(&self) -> &str {
        let host = self.endpoint.rsplit_once(':').map_or(&self.endpoint[..], |(host, _)| host);
        host.trim_matches(['[', ']'])
    }
}

#[cfg(debug_assertions)]
fn config_path() -> PathBuf {
    app_dir("APPDATA", ".config").join("config.json")
}


/// `%ProgramData%\TausVPN` on Windows: the exit-list cache. Elsewhere the user's state directory.
pub(crate) fn conf_dir() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into())).join("TausVPN")
    } else {
        app_dir("LOCALAPPDATA", ".local/state")
    }
}

/// `%APPDATA%\TausVPN` on Windows, `~/.config/tausvpn` elsewhere.
pub(crate) fn app_dir(windows_var: &str, unix_dir: &str) -> PathBuf {
    match std::env::var_os(windows_var) {
        Some(dir) if cfg!(windows) => PathBuf::from(dir).join("TausVPN"),
        _ => PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(unix_dir).join("tausvpn"),
    }
}

/// Whether this build honours `config.json`. Release builds never do: a file the user can
/// write must not be able to point the app at another exit.
pub const OVERRIDE_ALLOWED: bool = cfg!(debug_assertions);

/// The override a build may use: none unless `allowed`.
pub fn effective_override(allowed: bool, over: Option<Config>) -> Option<Config> {
    over.filter(|_| allowed)
}

/// The developer override: `config.json`, if there is one. Compiled out of release builds.
#[cfg(not(debug_assertions))]
pub async fn load_override() -> Result<Option<Config>, String> {
    Ok(None)
}

#[cfg(debug_assertions)]
pub async fn load_override() -> Result<Option<Config>, String> {
    let path = config_path();
    match tokio::fs::read_to_string(&path).await {
        Ok(text) => serde_json::from_str(&text).map(Some).map_err(|e| format!("{} is not valid: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("Could not read {}: {e}", path.display())),
    }
}

pub async fn connect(profile: Profile, config: Config) -> Result<Session, String> {
    if slot().is_some() {
        return Err("A tunnel is already up.".into());
    }
    // Before a key is registered anywhere: no driver, no point.
    let driver = driver::verify().map_err(|e| e.to_string())?;
    let number = profile.account.ok_or(NO_ACCOUNT)?;
    let mut ticket = account::current_ticket(profile.accounts_url.clone(), number.clone()).await?;

    let secret = StaticSecret::random_from_rng(rand_core::OsRng);
    let public_key = B64.encode(PublicKey::from(&secret).as_bytes());

    let mut peer: PeerConfig = match api(&config, reqwest::Method::POST, &public_key, &ticket, true).await {
        // A stale or skewed ticket, or peers left by a crash under the old ticket id: once, with a new one.
        Err(e) if ticket_is_the_problem(&e) => {
            account::forget_ticket();
            ticket = account::current_ticket(profile.accounts_url, number).await?;
            api(&config, reqwest::Method::POST, &public_key, &ticket, true).await?
        }
        other => other?,
    };

    // The key is registered: whatever fails from here, the exit forgets it again.
    let started = match check_endpoint(&config, &peer).and_then(|()| tunnel_config(secret.to_bytes(), &mut peer)) {
        Ok(tunnel_config) => {
            drop(secret);
            start(tunnel_config, driver).await
        }
        Err(e) => Err(e),
    };
    match started {
        Ok(()) => Ok(Session { public_key, address: peer.address, endpoint: peer.endpoint, config, ticket }),
        Err(e) => {
            let _ = api::<serde_json::Value>(&config, reqwest::Method::DELETE, &public_key, &ticket, false).await;
            Err(e)
        }
    }
}

/// Brings the tunnel up on a blocking thread (it changes adapters, routes and DNS) and keeps it.
/// `driver` holds `wireguard.dll` still until it is loaded.
async fn start(config: TunnelConfig, driver: driver::Verified) -> Result<(), String> {
    let tunnel = tokio::task::spawn_blocking(move || taus_tunnel::Tunnel::up_with_driver(&config, &driver.path))
        .await
        .map_err(|e| format!("The tunnel task failed: {e}"))?
        .map_err(|e| describe(&e))?;
    *slot() = Some(tunnel);
    Ok(())
}

/// Takes the live tunnel down, if there is one.
async fn stop() -> Result<(), String> {
    let Some(tunnel) = slot().take() else { return Ok(()) };
    tokio::task::spawn_blocking(move || tunnel.down())
        .await
        .map_err(|e| format!("The tunnel task failed: {e}"))?
        .map_err(|e| describe(&e))
}

/// Plain words for the UI. Never shows addresses or keys.
fn describe(error: &taus_tunnel::Error) -> String {
    use taus_tunnel::Error;
    match error {
        // ERROR_ACCESS_DENIED, ERROR_PRIVILEGE_NOT_HELD
        Error::Os { code: 5 | 1314, .. } => "TausVPN needs administrator rights. Close it and run it as administrator.".into(),
        Error::Os { what, code } => format!("The tunnel could not be set up: {what} failed (error {code:#x})."),
        Error::Driver(_) => "TausVPN's network driver could not be used. Reinstall TausVPN, or restart the computer.".into(),
        Error::NoGateway => "No internet connection: there is no route to reach the exit.".into(),
        Error::Invalid(why) => format!("The exit sent a configuration TausVPN cannot use: {why}."),
        Error::Unsupported => "TausVPN's tunnel is not available on this operating system yet.".into(),
    }
}

/// At start: removes what an earlier run left, since a tunnel cannot be adopted without its key.
/// A running 0.2.x service and its `taus.conf`, then a stale `taus` adapter.
pub async fn cleanup() -> Result<(), String> {
    tokio::task::spawn_blocking(|| {
        legacy::remove(&conf_dir())?;
        let driver = driver::verify().map_err(|e| e.to_string())?;
        taus_tunnel::remove_stale(Some(&driver.path)).map_err(|e| describe(&e))
    })
    .await
    .map_err(|e| format!("The cleanup task failed: {e}"))?
}

/// The exit's answer must send the tunnel where the signed list says the exit is.
fn check_endpoint(config: &Config, peer: &PeerConfig) -> Result<(), String> {
    match &config.wg_endpoint {
        Some(expected) if !crate::exits::same_endpoint(expected, &peer.endpoint) => {
            Err("The exit sent a WireGuard endpoint that is not the one in the exit list; refusing it.".into())
        }
        _ => Ok(()),
    }
}

/// Whether to renew now. `expires` is the current ticket's. A ticket already capped at
/// `paid_until` cannot be improved on, and nothing can be renewed once the paid
/// time is gone; both would only burn the service's ticket rate limit.
pub fn refresh_due(expires: u64, paid_until: Option<u64>, now: u64) -> bool {
    if paid_until.is_some_and(|p| p <= now) {
        return false;
    }
    expires.saturating_sub(now) < REFRESH_WITHIN && paid_until.is_none_or(|p| expires < p)
}

/// Registers the same key again, which extends it at the exit. The exit only
/// extends for the ticket id that registered the key, so the session's ticket is
/// renewed (same id, new expiry). The tunnel itself is untouched, so a failure
/// here costs nothing yet.
pub async fn refresh(session: Session, profile: Profile) -> Result<Ticket, String> {
    let number = profile.account.ok_or(NO_ACCOUNT)?;
    let ticket = account::ticket(profile.accounts_url, number, Some(session.ticket)).await?;
    let peer: PeerConfig = api(&session.config, reqwest::Method::POST, &session.public_key, &ticket, false).await?;
    if peer.address != session.address {
        return Err("The exit no longer knows this tunnel. Disconnect and connect again.".into());
    }
    Ok(ticket)
}

/// Creates `dir` if needed and makes it admin-only, refusing a link in its place.
pub(crate) async fn secure_dir(dir: &Path) -> Result<(), String> {
    tokio::fs::create_dir_all(dir).await.map_err(|e| format!("Could not create {}: {e}", dir.display()))?;
    ensure_plain(dir)?;
    lock_down(dir).await
}

/// Refuses a symlink or junction. `Ok(false)` if there is nothing at `path`.
pub(crate) fn check_plain(path: &Path) -> Result<bool, String> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("Could not inspect {}: {e}", path.display())),
    };
    #[cfg(windows)]
    let link = {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0 // FILE_ATTRIBUTE_REPARSE_POINT
    };
    #[cfg(not(windows))]
    let link = meta.file_type().is_symlink();
    if link {
        return Err(format!("{} is a link; refusing to use it.", path.display()));
    }
    Ok(true)
}

/// Like [`check_plain`], but the path has to exist.
fn ensure_plain(path: &Path) -> Result<(), String> {
    check_plain(path)?;
    Ok(())
}

/// Makes the directory owned by Administrators and open only to SYSTEM and
/// Administrators. Users can create folders in `%ProgramData%`, so one may be
/// pre-created; this runs before every use.
#[cfg(windows)]
pub(crate) async fn lock_down(dir: &Path) -> Result<(), String> {
    let icacls = |args: &[&std::ffi::OsStr]| {
        let mut command = command("icacls");
        command.args(args);
        async move { run(&mut command, "icacls is not available").await }
    };
    icacls(&[dir.as_os_str(), "/setowner".as_ref(), "*S-1-5-32-544".as_ref()]).await?;
    icacls(&[
        dir.as_os_str(),
        "/inheritance:r".as_ref(),
        "/grant:r".as_ref(),
        "*S-1-5-18:(OI)(CI)F".as_ref(),
        "*S-1-5-32-544:(OI)(CI)F".as_ref(),
    ])
    .await
}

#[cfg(not(windows))]
pub(crate) async fn lock_down(_dir: &Path) -> Result<(), String> {
    Ok(())
}

/// The tunnel for a validated `PeerConfig`: parsed into types that cannot carry anything else.
fn tunnel_config(private_key: [u8; 32], peer: &mut PeerConfig) -> Result<TunnelConfig, String> {
    let invalid = |name: &str| format!("The exit sent an invalid {name}; refusing it.");
    let address: Ipv4Addr = peer.address.strip_suffix("/32").and_then(|ip| ip.parse().ok()).ok_or_else(|| invalid("address"))?;
    let dns: Ipv4Addr = peer.dns.parse().map_err(|_| invalid("dns"))?;
    let key = B64.decode(&peer.server_public_key).ok().and_then(|k| <[u8; 32]>::try_from(k).ok()).ok_or_else(|| invalid("server_public_key"))?;
    let endpoint: SocketAddr = peer.endpoint.parse().map_err(|_| invalid("endpoint"))?;
    // Absent from an exit that predates pre-shared keys: the tunnel still works, without one.
    // Taken out of the answer and wiped once decoded.
    let preshared_key = peer
        .preshared_key
        .take()
        .map(Zeroizing::new)
        .map(|k| {
            let bytes = Zeroizing::new(B64.decode(k.as_bytes()).unwrap_or_default());
            <[u8; 32]>::try_from(bytes.as_slice()).map(PresharedKey::new).map_err(|_| invalid("preshared_key"))
        })
        .transpose()?;
    let config = TunnelConfig {
        private_key: PrivateKey::new(private_key),
        address,
        prefix: 32,
        dns: vec![dns],
        peer_public_key: key,
        preshared_key,
        endpoint,
        allowed_ips: vec![Cidr::ALL_V4],
        persistent_keepalive: KEEPALIVE,
    };
    config.validate().map_err(|_| invalid("configuration"))?;
    Ok(config)
}

/// Best effort: the tunnel comes down even if the exit cannot be reached.
pub async fn disconnect(session: Session) -> Result<(), String> {
    let down = stop().await;
    let _ = api::<serde_json::Value>(&session.config, reqwest::Method::DELETE, &session.public_key, &session.ticket, false).await;
    down
}

/// Why a call to the exit's API failed. The status is kept as a value, so callers
/// never have to look for it in a message.
#[derive(Debug, PartialEq, Eq)]
enum ExitError {
    /// The exit answered with a non-2xx status.
    Refused { status: reqwest::StatusCode, message: String },
    /// No answer, or one that could not be used.
    Failed(String),
}

/// Whether a fresh ticket could fix this refusal: 401 (expired, clock skew) or 429 (peer cap).
fn ticket_is_the_problem(e: &ExitError) -> bool {
    use reqwest::StatusCode as S;
    matches!(e, ExitError::Refused { status: S::UNAUTHORIZED | S::TOO_MANY_REQUESTS, .. })
}

impl std::fmt::Display for ExitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // The key is registered under another ticket, e.g. the exit restarted and the client reconnected.
            Self::Refused { status: reqwest::StatusCode::CONFLICT, .. } => {
                f.write_str("Another ticket owns this tunnel at the exit.")
            }
            Self::Refused { status: reqwest::StatusCode::UNAUTHORIZED, .. } => {
                f.write_str("The exit did not accept the ticket. It may have expired.")
            }
            Self::Refused { status, message } => write!(f, "The exit refused ({status}): {message}"),
            Self::Failed(message) => f.write_str(message),
        }
    }
}

impl From<ExitError> for String {
    fn from(e: ExitError) -> Self {
        e.to_string()
    }
}

/// TLS for the exit API: TLS 1.3 only, the hybrid X25519MLKEM768 as the one key exchange offered
/// (the answer carries the tunnel's pre-shared key, which must not be recordable under X25519
/// alone; an exit that cannot do it is refused), and the exit's own certificate as the only trust anchor.
pub fn exit_tls(cert_pem: &str) -> Result<rustls::ClientConfig, String> {
    use rustls::crypto::{CryptoProvider, aws_lc_rs};
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let bad = |e: &dyn std::fmt::Display| format!("Bad api_cert: {e}");
    let provider = CryptoProvider { kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768], ..aws_lc_rs::default_provider() };
    let cert = CertificateDer::from_pem_slice(cert_pem.as_bytes()).map_err(|e| bad(&e))?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).map_err(|e| bad(&e))?;
    Ok(rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

async fn api<T: serde::de::DeserializeOwned>(
    config: &Config,
    method: reqwest::Method,
    public_key: &str,
    ticket: &Ticket,
    preshared_key: bool,
) -> Result<T, ExitError> {
    let failed = ExitError::Failed;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(exit_tls(&config.api_cert).map_err(failed)?)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| failed(format!("HTTP client: {e}")))?;

    let response = client
        .request(method, format!("{}/v1/peers", config.api_url.trim_end_matches('/')))
        .header(reqwest::header::AUTHORIZATION, ticket.header().map_err(failed)?)
        .json(&PeerRequest { public_key: public_key.to_string(), preshared_key })
        .send()
        .await
        .map_err(|e| failed(format!("Could not reach the exit: {e}")))?;

    if response.status().is_success() {
        response.json().await.map_err(|e| failed(format!("Unexpected answer from the exit: {e}")))
    } else {
        let status = response.status();
        let message = response.json::<ApiError>().await.map(|e| e.error).unwrap_or_default();
        Err(ExitError::Refused { status, message })
    }
}

/// The one way to start a child process. The release build has no console of its own, so a
/// console program (icacls) would otherwise pop a terminal window each time it runs.
///
/// On Windows `tool` is run from its absolute path (`explorer` from the Windows directory,
/// anything else from System32), never searched for: this exe runs elevated and a planted
/// `icacls.exe` beside it or in the working directory must not win.
pub(crate) fn command(tool: &str) -> tokio::process::Command {
    #[cfg(windows)]
    {
        let dir = if tool == "explorer" { windows_dir(false) } else { windows_dir(true) };
        let mut command = tokio::process::Command::new(dir.join(format!("{tool}.exe")));
        command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        command
    }
    #[cfg(not(windows))]
    tokio::process::Command::new(tool)
}

/// `%SystemRoot%\System32` or `%SystemRoot%`, from the API rather than the environment.
#[cfg(windows)]
fn windows_dir(system32: bool) -> PathBuf {
    use std::os::windows::ffi::OsStringExt;
    use windows::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};

    let mut buf = [0u16; 260];
    // SAFETY: plain FFI writing into `buf`; the length returned is within it.
    let len = unsafe { if system32 { GetSystemDirectoryW(Some(&mut buf)) } else { GetWindowsDirectoryW(Some(&mut buf)) } };
    PathBuf::from(std::ffi::OsString::from_wide(&buf[..(len as usize).min(buf.len())]))
}

/// Runs the command, killing it if it takes longer than [`PROCESS_TIMEOUT`].
async fn output(command: &mut tokio::process::Command) -> std::io::Result<std::process::Output> {
    command.kill_on_drop(true);
    tokio::time::timeout(PROCESS_TIMEOUT, command.output())
        .await
        .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
}

async fn run(command: &mut tokio::process::Command, missing: &str) -> Result<(), String> {
    let out = output(command).await.map_err(|e| match e.kind() {
        std::io::ErrorKind::TimedOut => "The command did not finish in time and was stopped.".to_string(),
        _ => missing.to_string(),
    })?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        Err(format!("Tunnel failed: {}", stderr.trim()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn children_start_only_through_the_no_window_helper() {
        fn scan(dir: &Path, found: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    scan(&path, found);
                    continue;
                }
                let src = std::fs::read_to_string(&path).unwrap_or_default();
                let code = src.split("#[cfg(test)]").next().unwrap();
                // The helper itself is the one allowed call: the code after `fn command(`.
                let code = code.split("pub(crate) fn command(").next().unwrap();
                if code.contains("Command::new(") {
                    found.push(path.display().to_string());
                }
            }
        }
        let mut found = Vec::new();
        scan(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut found);
        assert!(found.is_empty(), "start children through tunnel::command: {found:?}");
    }

    fn peer() -> PeerConfig {
        PeerConfig {
            address: "10.8.0.2/32".into(),
            dns: "10.8.0.1".into(),
            server_public_key: B64.encode([9u8; 32]),
            endpoint: "203.0.113.5:51820".into(),
            preshared_key: None,
        }
    }

    #[test]
    fn the_exits_preshared_key_reaches_the_tunnel_config() {
        let psk = |k: Option<String>| tunnel_config([1; 32], &mut PeerConfig { preshared_key: k, ..peer() });
        assert!(psk(None).is_ok(), "an exit without the field still works");
        assert!(psk(Some(B64.encode([7u8; 32]))).is_ok());
        assert!(!format!("{:?}", psk(Some(B64.encode([7u8; 32]))).unwrap()).contains("[7"), "never printed");
        for bad in ["", "not base64!", &B64.encode([7u8; 31]), &B64.encode([7u8; 33]), &B64.encode([0u8; 32])] {
            assert!(psk(Some(bad.to_string())).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_peer_becomes_a_full_tunnel_config() {
        let c = tunnel_config([7; 32], &mut peer()).unwrap();
        assert_eq!((c.address, c.prefix), ("10.8.0.2".parse().unwrap(), 32));
        assert_eq!(c.dns, ["10.8.0.1".parse::<Ipv4Addr>().unwrap()]);
        assert_eq!(c.peer_public_key, [9; 32]);
        assert_eq!(c.endpoint, "203.0.113.5:51820".parse().unwrap());
        assert_eq!(c.allowed_ips, [Cidr::ALL_V4], "everything goes through the tunnel");
        assert_eq!(c.persistent_keepalive, 25);
        assert!(!format!("{c:?}").contains("07"), "the key is redacted");
    }

    #[test]
    fn malformed_peer_fields_are_rejected() {
        let key = B64.encode([7u8; 32]);
        type Setter = fn(&mut PeerConfig, &str);
        let cases: [(&str, Setter); 4] = [
            ("address", |p, v| p.address = v.into()),
            ("dns", |p, v| p.dns = v.into()),
            ("server_public_key", |p, v| p.server_public_key = v.into()),
            ("endpoint", |p, v| p.endpoint = v.into()),
        ];
        let bad: [(&str, &[&str]); 4] = [
            ("address", &["10.8.0.2", "10.8.0.2/24", "10.8.0.2/32\nPostUp = calc", "::1/32", "x/32", "10.8.0.2/32\r", "0.0.0.0/32", "127.0.0.1/32", ""]),
            ("dns", &["10.8.0.1\nPostUp = calc", "10.8.0.1\r", "dns.example", "10.8.0.1\0", "2001:db8::1", ""]),
            (
                "server_public_key",
                &["c2VydmVy", "!!!", "AAAA\nBBBB", "", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="],
            ),
            ("endpoint", &["203.0.113.5", "203.0.113.5:51820\nPostUp = x", "host:51820", "203.0.113.5:99999", "x\x7f", "[2001:db8::5]:51820", "203.0.113.5:0"]),
        ];
        for (name, values) in bad {
            let set = cases.iter().find(|(n, _)| *n == name).unwrap().1;
            for value in values {
                let mut p = peer();
                set(&mut p, value);
                let k: [u8; 32] = B64.decode(&key).unwrap().try_into().unwrap();
                assert!(tunnel_config(k, &mut p).is_err(), "{name} = {value:?} accepted");
            }
        }
    }

    #[test]
    fn a_zero_private_key_is_refused() {
        assert!(tunnel_config([0; 32], &mut peer()).is_err());
    }

    #[test]
    fn exit_ip_strips_port_and_brackets() {
        let session = |endpoint: &str| Session {
            public_key: String::new(),
            address: String::new(),
            endpoint: endpoint.into(),
            config: Config { api_url: "https://x".into(), api_cert: "c".into(), wg_endpoint: None },
            ticket: Ticket::new("t", 1),
        };
        assert_eq!(session("203.0.113.5:51820").exit_ip(), "203.0.113.5");
        assert_eq!(session("[::1]:51820").exit_ip(), "::1");
        assert_eq!(session("203.0.113.5").exit_ip(), "203.0.113.5");
    }

    #[test]
    fn a_release_build_has_no_override() {
        let dev = Config { api_url: "https://127.0.0.1:8443".into(), api_cert: "c".into(), wg_endpoint: None };
        assert_eq!(effective_override(false, Some(dev.clone())), None);
        assert_eq!(effective_override(true, Some(dev.clone())), Some(dev));
        assert_eq!(effective_override(true, None), None);
        assert_eq!(OVERRIDE_ALLOWED, cfg!(debug_assertions));
    }

    #[test]
    fn the_exit_may_only_answer_with_the_listed_endpoint() {
        let exit = |ep: Option<&str>| Config { api_url: "https://x".into(), api_cert: "c".into(), wg_endpoint: ep.map(Into::into) };
        let at = |ep: &str| PeerConfig { endpoint: ep.into(), ..peer() };
        assert!(check_endpoint(&exit(Some("203.0.113.5:51820")), &at("203.0.113.5:51820")).is_ok());
        assert!(check_endpoint(&exit(Some("203.0.113.5:51820")), &at("203.0.113.6:51820")).is_err());
        assert!(check_endpoint(&exit(Some("203.0.113.5:51820")), &at("203.0.113.5:51821")).is_err());
        assert!(check_endpoint(&exit(Some("203.0.113.5:51820")), &at("evil.example:51820")).is_err());
        assert!(check_endpoint(&exit(Some("[2001:db8::5]:1")), &at("[2001:0db8:0::5]:1")).is_ok(), "compared as addresses");
        assert!(check_endpoint(&exit(None), &at("198.51.100.1:1")).is_ok(), "the override has none");
    }

    #[test]
    fn the_config_host_is_for_display() {
        let c = |u: &str| Config { api_url: u.into(), api_cert: "c".into(), wg_endpoint: None };
        assert_eq!(c("https://127.0.0.1:8443").host(), "127.0.0.1:8443");
        assert_eq!(c("https://exit.example:8443/v1").host(), "exit.example:8443");
    }

    #[test]
    fn a_legacy_token_in_config_is_ignored() {
        let config: Config = serde_json::from_str(r#"{"api_url":"https://x","api_cert":"c","token":"s3cret"}"#).unwrap();
        assert_eq!(config.api_url, "https://x");
        assert!(!format!("{config:?}").contains("s3cret"));
    }

    #[test]
    fn session_debug_hides_the_ticket() {
        let session = Session {
            public_key: "k".into(),
            address: String::new(),
            endpoint: String::new(),
            config: Config { api_url: "https://x".into(), api_cert: "c".into(), wg_endpoint: None },
            ticket: Ticket::new("s3cret.sig", 9),
        };
        let shown = format!("{session:?}");
        assert!(!shown.contains("s3cret") && shown.contains("<redacted>"), "{shown}");
    }

    #[test]
    fn only_401_and_429_call_for_a_new_ticket() {
        use reqwest::StatusCode as S;
        let refused = |status| ExitError::Refused { status, message: String::new() };
        assert!(ticket_is_the_problem(&refused(S::UNAUTHORIZED)) && ticket_is_the_problem(&refused(S::TOO_MANY_REQUESTS)));
        assert!(!ticket_is_the_problem(&refused(S::CONFLICT)) && !ticket_is_the_problem(&ExitError::Failed("x".into())));
    }

    #[test]
    fn exit_errors_carry_the_status() {
        let refused = |status| ExitError::Refused { status, message: "m".into() };
        assert_eq!(refused(reqwest::StatusCode::CONFLICT).to_string(), "Another ticket owns this tunnel at the exit.");
        assert!(refused(reqwest::StatusCode::UNAUTHORIZED).to_string().contains("did not accept the ticket"));
        assert_eq!(refused(reqwest::StatusCode::TOO_MANY_REQUESTS).to_string(), "The exit refused (429 Too Many Requests): m");
        // A message that merely mentions a status is not mistaken for it.
        assert_eq!(ExitError::Failed("(409".into()).to_string(), "(409");
        assert_eq!(String::from(ExitError::Failed("x".into())), "x");
    }

    #[test]
    fn tunnel_errors_become_plain_messages() {
        use taus_tunnel::Error;
        let admin = "TausVPN needs administrator rights. Close it and run it as administrator.";
        assert_eq!(describe(&Error::Os { what: "adding a route", code: 5 }), admin);
        assert_eq!(describe(&Error::Os { what: "creating the adapter", code: 1314 }), admin);
        assert_eq!(
            describe(&Error::Os { what: "adding a route", code: 0x57 }),
            "The tunnel could not be set up: adding a route failed (error 0x57)."
        );
        assert!(describe(&Error::Driver("x".into())).contains("Reinstall TausVPN"));
        assert!(describe(&Error::NoGateway).contains("No internet connection"));
        assert!(describe(&Error::Invalid("allowed_ips is empty".into())).contains("allowed_ips is empty"));
        assert!(describe(&Error::Unsupported).contains("not available"));
        for e in [Error::Unsupported, Error::NoGateway, Error::Driver("C:\\secret".into())] {
            assert!(!describe(&e).contains("WireGuard for Windows"), "no stale install advice");
        }
    }

    #[test]
    fn the_watchdog_decides_from_the_handshake() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(10_000);
        let ago = |s| Some(now - Duration::from_secs(s));
        let secs = Duration::from_secs;
        assert_eq!(watch(secs(3), None, now), Verdict::Keep, "still waiting for the first");
        assert_eq!(watch(secs(10), None, now), Verdict::Keep);
        assert_eq!(watch(secs(11), None, now), Verdict::TearDown(UNREACHABLE));
        assert_eq!(watch(secs(11), ago(1), now), Verdict::Keep);
        assert_eq!(watch(secs(500), ago(180), now), Verdict::Keep);
        assert_eq!(watch(secs(500), ago(181), now), Verdict::TearDown(CONNECTION_LOST));
        assert_eq!(watch(secs(500), Some(now + secs(60)), now), Verdict::Keep, "clock set back");
    }

    #[test]
    fn refresh_decision() {
        const NOW: u64 = 1_000_000;
        const PAID: Option<u64> = Some(NOW + 30 * 86_400);
        // Tickets last 12 h. Plenty left on the ticket: wait. Under an hour: renew.
        const LIFETIME: u64 = 12 * 3600;
        assert!(!refresh_due(NOW + LIFETIME, PAID, NOW), "just issued");
        assert!(!refresh_due(NOW + LIFETIME - 600, PAID, NOW));
        assert!(!refresh_due(NOW + 3600, PAID, NOW));
        assert!(refresh_due(NOW + 3599, PAID, NOW));
        assert!(refresh_due(NOW, PAID, NOW), "already past the exit's expiry");
        assert!(refresh_due(NOW + 60, None, NOW), "status unknown: still renew");
        // Capped at paid_until: nothing to gain. Paid time gone: nothing to ask for.
        assert!(!refresh_due(NOW + 600, Some(NOW + 600), NOW));
        assert!(!refresh_due(NOW + 60, Some(NOW - 1), NOW));
    }

    #[test]
    fn links_are_refused() {
        let dir = std::env::temp_dir().join(format!("taus-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("f");
        std::fs::write(&file, "x").unwrap();
        assert_eq!(check_plain(&file), Ok(true));
        assert_eq!(check_plain(&dir.join("missing")), Ok(false));
        #[cfg(unix)]
        {
            let link = dir.join("l");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(check_plain(&link).is_err());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_exit_api_negotiates_only_the_hybrid_group() {
        use rustls::crypto::{CryptoProvider, aws_lc_rs};
        use rustls::pki_types::{PrivateKeyDer, ServerName};
        use std::io::{Read, Write};
        use std::sync::Arc;

        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let key = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let serve = |groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>| {
            let provider = CryptoProvider { kx_groups: groups, ..aws_lc_rs::default_provider() };
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert.cert.der().clone()], key.clone_key())
                .unwrap();
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                let (tcp, _) = listener.accept().unwrap();
                let mut tls = rustls::StreamOwned::new(rustls::ServerConnection::new(Arc::new(config)).unwrap(), tcp);
                let _ = tls.write_all(b"hi").and_then(|()| tls.flush());
            });
            port
        };
        let connect = |port: u16| {
            let config = exit_tls(&cert.cert.pem()).unwrap();
            let tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            let name = ServerName::try_from("127.0.0.1").unwrap();
            let mut tls = rustls::StreamOwned::new(rustls::ClientConnection::new(Arc::new(config), name).unwrap(), tcp);
            let mut got = [0u8; 2];
            tls.read_exact(&mut got).map(|()| tls.conn.negotiated_key_exchange_group().map(|g| g.name()))
        };
        // A server with the daemon's own defaults: the app reaches it with the hybrid group.
        let port = serve(aws_lc_rs::default_provider().kx_groups);
        assert_eq!(connect(port).unwrap(), Some(rustls::NamedGroup::X25519MLKEM768));
        // One that only has X25519 is refused rather than used.
        let port = serve(vec![aws_lc_rs::kx_group::X25519]);
        assert!(connect(port).is_err());
        // The account service's ordinary client prefers the hybrid group too.
        assert_eq!(aws_lc_rs::default_provider().kx_groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
    }
}
