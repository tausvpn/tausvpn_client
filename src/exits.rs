//! The exit list: fetched from the account service, verified against the keys built into
//! this app, cached on disk, and used to pick an exit. No UI here.
//!
//! The service is reached with the system's roots like the rest of `account`, but the list is
//! trusted because of its signature, not the connection. The cache holds the signed envelope
//! as received, so it is verified again on every load, including its age. It lives in the
//! admin-only `%ProgramData%\TausVPN` next to the highest `issued_at` ever accepted, and a
//! list dated below that (less a little slack) is refused: an old list, though signed and
//! young enough, cannot be put back to hide a newer one.

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use taus_library::exits::{self, Exit, ExitsError, MAX_AGE, MAX_ENVELOPE, VerifyingKey};
use taus_library::pq;

use crate::account;
use crate::tunnel::{self, Config};

/// The exit-list public keys (standard base64), from `tausvpn_accounts keys generate`. The
/// first signs the live list; the second is the backup key.
/// An installed client can only be moved to a new key by a new build, so losing the first
/// is survived by signing with the second and shipping a build without the first.
pub const LIST_KEYS: [&str; 2] = [
    "Z33b7ftZ30eM4v6fegPB2obK/0UMTqe75qd7ErCzaWw=",
    "nVvHFVhb30iUA+bOHEGrPIhhaQRPX55PvPyYIMLlmFQ=",
];

/// How much older than the highest list seen a new one may be (a failover to a server whose
/// clock runs behind, or a retry across the 60 s signing interval).
const ROLLBACK_SLACK: u64 = 600;

/// How far the local clock may be from the server's before it is blamed.
const CLOCK_BLAME: u64 = 3600;

/// How often a running app asks for the list again.
pub const REFETCH_EVERY: Duration = Duration::from_secs(6 * 3600);

const CACHE: &str = "exits.json";
const FLOOR: &str = "exits.floor";

fn keys() -> Vec<VerifyingKey> {
    exits::parse_keys(&LIST_KEYS)
}

/// The exit-list ML-DSA-65 public keys (standard base64, from `tausvpn_accounts keys generate-pq`):
/// the live one and a backup. While this is set, a list must carry a valid `sig_pq` from
/// one of them as well as an Ed25519 `sig`.
pub const LIST_PQ_KEYS: &[&str] = &[
    // Live (account service).
    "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",
    // Backup.
    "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",
];
taus_library::forbid_test_keys!(LIST_PQ_KEYS);

fn pq_keys() -> Vec<pq::VerifyingKey> {
    pq::parse_keys(LIST_PQ_KEYS)
}

/// A verified list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded {
    pub issued_at: u64,
    pub exits: Vec<Exit>,
}

/// The list in `envelope`, or why it is refused. `floor` is the highest `issued_at` accepted
/// before; `server` the service's own idea of the time (its `Date` header), if known, which
/// only changes the wording of an age refusal.
pub fn verify(envelope: &str, keys: &[VerifyingKey], pq_keys: &[pq::VerifyingKey], now: u64, floor: u64, server: Option<u64>) -> Result<Loaded, String> {
    let list = exits::verify_exit_list(envelope, keys, pq_keys, now, MAX_AGE).map_err(|e| refusal(e, now, server))?;
    if list.issued_at.saturating_add(ROLLBACK_SLACK) < floor {
        return Err("The exit list is older than one already seen. It was refused.".into());
    }
    Ok(Loaded { issued_at: list.issued_at, exits: list.exits })
}

fn refusal(e: ExitsError, now: u64, server: Option<u64>) -> String {
    match e {
        ExitsError::Stale | ExitsError::FromTheFuture => match server.map(|s| now.abs_diff(s)).filter(|d| *d >= CLOCK_BLAME) {
            Some(off) => format!("Your clock is off by about {} hours, so the exit list looks out of date.", (off + 1800) / 3600),
            None => format!("The exit list is not current ({e}). Is your clock right?"),
        },
        e => format!("The exit list was refused: {e}."),
    }
}

/// `Sun, 06 Nov 1994 08:49:37 GMT` as unix seconds (the only form HTTP servers send today).
fn http_date(text: &str) -> Option<u64> {
    let mut parts = text.split_whitespace();
    let (_day, d, mon, y, time, zone) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    if zone != "GMT" || parts.next().is_some() {
        return None;
    }
    let (d, y): (u64, i64) = (d.parse().ok()?, y.parse().ok()?);
    let m = 1 + ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().position(|n| *n == mon)? as i64;
    let mut t = time.splitn(3, ':').map(|v| v.parse::<u64>().ok());
    let (h, mi, sec) = (t.next()??, t.next()??, t.next()??);
    if !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    // Days since 1970-01-01 (Howard Hinnant's civil-from-days, inverted).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    u64::try_from(days).ok()?.checked_mul(86_400)?.checked_add(h * 3600 + mi * 60 + sec)
}

/// The highest `issued_at` accepted so far; 0 if unknown.
fn read_floor(dir: &Path) -> u64 {
    read_plain(&dir.join(FLOOR)).and_then(|t| t.trim().parse().ok()).unwrap_or(0)
}

/// The file's text; nothing if it is missing, unreadable or a link.
fn read_plain(path: &Path) -> Option<String> {
    tunnel::check_plain(path).ok()?.then_some(())?;
    std::fs::read_to_string(path).ok()
}

/// The cache in `dir`, if it is there and still verifies. Anything else is simply no cache.
fn load(dir: &Path, keys: &[VerifyingKey], pq_keys: &[pq::VerifyingKey], now: u64) -> Option<Loaded> {
    verify(&read_plain(&dir.join(CACHE))?, keys, pq_keys, now, read_floor(dir), None).ok()
}

/// Writes next to the target, then renames, so a crash leaves the old file.
fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)
}

/// Keeps `envelope` as the cache and raises the floor to its `issued_at`, which counts at
/// most as `now`: a list dated ahead (the clocks may differ) must not lock out the real ones.
fn save(dir: &Path, envelope: &str, issued_at: u64, now: u64) -> std::io::Result<()> {
    write_atomic(&dir.join(CACHE), envelope)?;
    let floor = read_floor(dir).max(issued_at.min(now));
    write_atomic(&dir.join(FLOOR), &floor.to_string())
}

/// The last good list, for the first paint.
pub async fn cached() -> Option<Loaded> {
    let dir = tunnel::conf_dir();
    // Nothing yet is no cache; so is a folder that cannot be locked down.
    if !tunnel::check_plain(&dir).ok()? {
        return None;
    }
    tunnel::lock_down(&dir).await.ok()?;
    load(&dir, &keys(), &pq_keys(), account::now())
}

/// Fetches the list, verifies it and keeps it as the new cache.
pub async fn fetch(accounts_url: String) -> Result<Loaded, String> {
    let (envelope, server) = download(&accounts_url).await?;
    let now = account::now();
    let dir = tunnel::conf_dir();
    // A folder that cannot be used costs the floor and the offline start, not the list.
    let usable = tunnel::secure_dir(&dir).await.is_ok();
    let floor = if usable { read_floor(&dir) } else { 0 };
    let loaded = verify(&envelope, &keys(), &pq_keys(), now, floor, server)?;
    if usable {
        let _ = save(&dir, &envelope, loaded.issued_at, now);
    }
    Ok(loaded)
}

/// The body and the server's `Date`.
async fn download(url: &str) -> Result<(String, Option<u64>), String> {
    let fail = |e: reqwest::Error| format!("Could not fetch the exit list: {e}");
    let mut response = account::request(url, reqwest::Method::GET, "/v1/exits", None)?.send().await.map_err(fail)?;
    if !response.status().is_success() {
        return Err(format!("The account service has no exit list ({}).", response.status()));
    }
    let date = response.headers().get(reqwest::header::DATE).and_then(|v| v.to_str().ok()).and_then(http_date);
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(fail)? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_ENVELOPE {
            return Err("The exit list is too large.".into());
        }
    }
    let body = String::from_utf8(body).map_err(|_| "The exit list is not text.")?;
    Ok((body, date))
}

impl From<&Exit> for Config {
    fn from(exit: &Exit) -> Self {
        Config { api_url: exit.api_url.clone(), api_cert: exit.api_cert.clone(), wg_endpoint: Some(exit.wg_endpoint.clone()) }
    }
}

/// The exit with this id. With nothing saved, the first one; a saved id the list no longer
/// has gives none, so the user chooses again instead of landing somewhere else unasked.
pub fn select<'a>(list: &'a [Exit], saved: Option<&str>) -> Option<&'a Exit> {
    match saved {
        Some(id) => list.iter().find(|e| e.id == id),
        None => list.first(),
    }
}

/// The same address and port, compared as parsed values: no spelling or DNS name can pass.
pub fn same_endpoint(a: &str, b: &str) -> bool {
    matches!((a.parse::<SocketAddr>(), b.parse::<SocketAddr>()), (Ok(a), Ok(b)) if a == b)
}

/// What to connect to: a developer's `config.json` (debug builds) wins over the list.
pub fn target(over: Option<&Config>, list: &[Exit], saved: Option<&str>) -> Option<Config> {
    over.cloned().or_else(|| select(list, saved).map(Config::from))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use taus_library::exits::{ExitList, SigningKey, sign_exit_list};

    const NOW: u64 = 1_800_000_000;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[8; 32])
    }

    fn exit(id: &str, ip: &str) -> Exit {
        Exit {
            id: id.into(),
            country: "NO".into(),
            city: "Oslo".into(),
            api_url: format!("https://{ip}:8443"),
            api_cert: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".into(),
            wg_endpoint: format!("{ip}:51820"),
        }
    }

    fn signed(issued_at: u64) -> String {
        let exits = vec![exit("no-osl-1", "203.0.113.5"), exit("se-sto-1", "203.0.113.6")];
        sign_exit_list(&key(), None, &ExitList { v: 1, issued_at, exits })
    }

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("taus-client-exits-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn ok(envelope: &str, keys: &[VerifyingKey], now: u64) -> Result<Loaded, String> {
        verify(envelope, keys, &[], now, 0, None)
    }

    #[test]
    fn the_built_in_keys_are_two_real_distinct_keys() {
        let keys = keys();
        assert_eq!(keys.len(), 2, "LIST_KEYS: the live key and the backup");
        assert_ne!(keys[0], keys[1]);
    }

    #[test]
    fn a_list_signed_by_either_built_in_key_verifies() {
        let (primary, backup) = (SigningKey::from_bytes(&[1; 32]), SigningKey::from_bytes(&[2; 32]));
        let keys = [primary.verifying_key(), backup.verifying_key()];
        let list = || ExitList { v: 1, issued_at: NOW, exits: vec![exit("no-osl-1", "203.0.113.5")] };
        for k in [&primary, &backup] {
            assert_eq!(ok(&sign_exit_list(k, None, &list()), &keys, NOW).unwrap().exits.len(), 1);
        }
        // With the primary dropped (the recovery build) only the backup is accepted.
        assert!(ok(&sign_exit_list(&primary, None, &list()), &keys[1..], NOW).is_err());
        assert!(ok(&sign_exit_list(&backup, None, &list()), &keys[1..], NOW).is_ok());
    }

    #[test]
    fn a_signed_list_verifies_and_others_do_not() {
        let keys = [key().verifying_key()];
        assert_eq!(ok(&signed(NOW), &keys, NOW).unwrap().exits.len(), 2);
        let other = [SigningKey::from_bytes(&[9; 32]).verifying_key()];
        assert!(ok(&signed(NOW), &other, NOW).unwrap_err().contains("bad exit list signature"));
        assert!(ok(&signed(NOW).replace('A', "B"), &keys, NOW).is_err());
        assert!(ok("", &keys, NOW).is_err());
        assert!(ok(&signed(NOW), &[], NOW).is_err(), "no trusted key, no list");
    }

    #[test]
    fn an_old_list_is_refused_after_a_week() {
        let keys = [key().verifying_key()];
        assert_eq!(MAX_AGE, 7 * 24 * 3600);
        assert!(ok(&signed(NOW), &keys, NOW + MAX_AGE).is_ok());
        assert!(ok(&signed(NOW), &keys, NOW + MAX_AGE + 1).unwrap_err().contains("clock"));
    }

    #[test]
    fn an_older_list_than_one_seen_is_refused() {
        let keys = [key().verifying_key()];
        let floor = NOW;
        assert!(verify(&signed(NOW), &keys, &[], NOW, floor, None).is_ok());
        assert!(verify(&signed(NOW - ROLLBACK_SLACK), &keys, &[], NOW, floor, None).is_ok(), "within the slack");
        let e = verify(&signed(NOW - ROLLBACK_SLACK - 1), &keys, &[], NOW, floor, None).unwrap_err();
        assert!(e.contains("older than one already seen"), "{e}");
        assert!(verify(&signed(NOW + 5), &keys, &[], NOW, floor, None).is_ok());
    }

    #[test]
    fn the_floor_rises_with_every_save_and_never_beyond_the_clock() {
        let dir = dir("floor");
        assert_eq!(read_floor(&dir), 0);
        save(&dir, &signed(NOW), NOW, NOW).unwrap();
        assert_eq!(read_floor(&dir), NOW);
        save(&dir, &signed(NOW - 5_000), NOW - 5_000, NOW).unwrap();
        assert_eq!(read_floor(&dir), NOW, "never lowered");
        // Dated a day ahead: counts as now only.
        save(&dir, &signed(NOW + 86_400), NOW + 86_400, NOW).unwrap();
        assert_eq!(read_floor(&dir), NOW);
        std::fs::write(dir.join(FLOOR), "junk").unwrap();
        assert_eq!(read_floor(&dir), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_cache_is_written_and_read_back() {
        let dir = dir("roundtrip");
        let keys = [key().verifying_key()];
        assert!(load(&dir, &keys, &[], NOW).is_none(), "nothing yet");
        save(&dir, &signed(NOW), NOW, NOW).unwrap();
        let cached = load(&dir, &keys, &[], NOW).unwrap();
        assert_eq!((cached.exits[0].id.as_str(), cached.issued_at), ("no-osl-1", NOW));
        assert!(!dir.join("exits.tmp").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_cache_is_verified_again_on_load() {
        let dir = dir("reverify");
        let keys = [key().verifying_key()];
        save(&dir, &signed(NOW), NOW, NOW).unwrap();
        // Too old now.
        assert!(load(&dir, &keys, &[], NOW + MAX_AGE + 1).is_none());
        // Edited on disk.
        std::fs::write(dir.join(CACHE), signed(NOW).replace('A', "B")).unwrap();
        assert!(load(&dir, &keys, &[], NOW).is_none());
        // Signed by someone else.
        let other = SigningKey::from_bytes(&[9; 32]);
        let exits = vec![exit("evil-1", "198.51.100.9")];
        std::fs::write(dir.join(CACHE), sign_exit_list(&other, None, &ExitList { v: 1, issued_at: NOW, exits })).unwrap();
        assert!(load(&dir, &keys, &[], NOW).is_none());
        // Garbage.
        std::fs::write(dir.join(CACHE), "{").unwrap();
        assert!(load(&dir, &keys, &[], NOW).is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_cache_older_than_the_floor_is_not_used() {
        let dir = dir("rollback");
        let keys = [key().verifying_key()];
        save(&dir, &signed(NOW - 3_600), NOW - 3_600, NOW).unwrap();
        assert!(load(&dir, &keys, &[], NOW).is_some());
        std::fs::write(dir.join(FLOOR), NOW.to_string()).unwrap();
        assert!(load(&dir, &keys, &[], NOW).is_none(), "an older, still valid, list was put back");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_clock_that_is_off_is_named() {
        let keys = [key().verifying_key()];
        let day = 86_400;
        // Our clock is 10 days ahead of the server's: the list looks old.
        let ahead = NOW + 10 * day;
        let e = verify(&signed(NOW), &keys, &[], ahead, 0, Some(NOW)).unwrap_err();
        assert!(e.contains("clock is off by about 240 hours"), "{e}");
        // Our clock is 3 days behind: the list is from the future.
        let e = verify(&signed(NOW), &keys, &[], NOW - 3 * day, 0, Some(NOW)).unwrap_err();
        assert!(e.contains("clock is off by about 72 hours"), "{e}");
        // The server agrees with us: the list really is old.
        let e = verify(&signed(NOW), &keys, &[], ahead, 0, Some(ahead)).unwrap_err();
        assert!(e.contains("not current"), "{e}");
        assert!(verify(&signed(NOW), &keys, &[], ahead, 0, None).unwrap_err().contains("not current"));
        // Other refusals are not blamed on the clock.
        let other = [SigningKey::from_bytes(&[9; 32]).verifying_key()];
        assert!(!verify(&signed(NOW), &other, &[], ahead, 0, Some(NOW)).unwrap_err().contains("clock"));
    }

    #[test]
    fn http_dates_parse() {
        assert_eq!(http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(http_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_777));
        assert_eq!(http_date("Tue, 29 Feb 2028 23:59:59 GMT"), Some(1_835_481_599));
        for bad in ["", "Sun, 06 Nov 1994 08:49:37", "Sun, 06 Nov 1994 08:49:37 PST", "Sun, 06 Foo 1994 08:49:37 GMT", "Sun, 32 Nov 1994 08:49:37 GMT", "Sun, 06 Nov 1994 25:49:37 GMT", "Sun, 06 Nov 1969 08:49:37 GMT", "x"] {
            assert_eq!(http_date(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn selection_never_moves_a_saved_choice() {
        let list = [exit("no-osl-1", "203.0.113.5"), exit("se-sto-1", "203.0.113.6")];
        assert_eq!(select(&list, Some("se-sto-1")).unwrap().id, "se-sto-1");
        assert!(select(&list, Some("gone")).is_none(), "the user is asked, not moved");
        assert_eq!(select(&list, None).unwrap().id, "no-osl-1");
        assert!(select(&[], Some("no-osl-1")).is_none());
        assert!(select(&[], None).is_none());
    }

    #[test]
    fn endpoints_are_parsed_before_they_are_compared() {
        assert!(same_endpoint("203.0.113.5:51820", "203.0.113.5:51820"));
        assert!(!same_endpoint("203.0.113.5:51820", "203.0.113.5:51821"));
        assert!(!same_endpoint("exit.example:1", "exit.example:1"), "names are never equal");
        assert!(!same_endpoint("", ""));
    }

    #[test]
    fn config_json_overrides_the_list() {
        let list = [exit("no-osl-1", "203.0.113.5")];
        let dev = Config { api_url: "https://127.0.0.1:8443".into(), api_cert: "dev".into(), wg_endpoint: None };
        assert_eq!(target(Some(&dev), &list, Some("no-osl-1")), Some(dev.clone()));
        assert_eq!(target(Some(&dev), &[], None), Some(dev));
        let chosen = target(None, &list, None).unwrap();
        assert_eq!(chosen, Config::from(&list[0]));
        assert_eq!(chosen.wg_endpoint.as_deref(), Some("203.0.113.5:51820"));
        assert_eq!(target(None, &[], None), None);
        assert_eq!(target(None, &list, Some("gone")), None);
    }

    /// The embedded keys, pinned: swapping one is a deliberate edit of this test as well.
    #[test]
    fn the_built_in_keys_are_the_pinned_ones() {
        let keys = pq_keys();
        assert_eq!(keys.len(), 2, "LIST_PQ_KEYS: the live key and the backup");
        assert_ne!(keys[0], keys[1]);
        assert!(LIST_PQ_KEYS.iter().all(|k| *k == k.trim()));
        let fp: Vec<_> = LIST_PQ_KEYS.iter().map(|k| pq::fingerprint(k)).collect();
        assert_eq!(
            fp,
            [
                "d6f4f9ae83891f9dffe3a07881c21b4e5d8ae5279a46c26afd1a9c085fd24583",
                "e8623708f249fdc3b1d021f04eb3e8801d288e6120b4f97733d0e73a8ec1d228",
            ]
        );
        assert_eq!(LIST_KEYS.len(), 2);
    }

    /// Two explicit PQ keys, independent of what is embedded.
    fn test_pq_keys() -> [pq::VerifyingKey; 2] {
        [pq::public_key(&pq::test_key(0)), pq::public_key(&pq::test_key(1))]
    }

    #[test]
    fn with_pq_keys_both_signatures_are_needed() {
        let list = || ExitList { v: 1, issued_at: NOW, exits: vec![exit("no-osl-1", "203.0.113.5")] };
        let keys = [key().verifying_key()];
        let pq = test_pq_keys();
        for n in 0..2 {
            let dual = sign_exit_list(&key(), Some(&taus_library::pq::test_key(n)), &list());
            assert!(verify(&dual, &keys, &pq, NOW, 0, None).is_ok(), "pq key {n}");
            assert!(verify(&dual, &keys, &[], NOW, 0, None).is_ok(), "no pq keys embedded");
            // A good sig_pq does not rescue a bad Ed25519 signature.
            let other = [SigningKey::from_bytes(&[9; 32]).verifying_key()];
            assert!(verify(&dual, &other, &pq, NOW, 0, None).is_err());
        }
        // The old format (no sig_pq) is refused once PQ keys are embedded: no downgrade.
        let old = sign_exit_list(&key(), None, &list());
        assert!(verify(&old, &keys, &[], NOW, 0, None).is_ok());
        let e = verify(&old, &keys, &pq, NOW, 0, None).unwrap_err();
        assert!(e.contains("post-quantum"), "{e}");
        // A sig_pq from a key that is not embedded.
        let stranger = taus_library::pq::signing_key(&[9; 32]);
        assert!(verify(&sign_exit_list(&key(), Some(&stranger), &list()), &keys, &pq, NOW, 0, None).is_err());
    }

    #[test]
    fn a_cache_without_sig_pq_is_no_cache_once_pq_keys_are_embedded() {
        let dir = dir("pqcache");
        let keys = [key().verifying_key()];
        let list = ExitList { v: 1, issued_at: NOW, exits: vec![exit("no-osl-1", "203.0.113.5")] };
        std::fs::write(dir.join(CACHE), sign_exit_list(&key(), None, &list)).unwrap();
        assert!(load(&dir, &keys, &test_pq_keys(), NOW).is_none());
        std::fs::write(dir.join(CACHE), sign_exit_list(&key(), Some(&taus_library::pq::test_key(1)), &list)).unwrap();
        assert!(load(&dir, &keys, &test_pq_keys(), NOW).is_some());
    }
}
