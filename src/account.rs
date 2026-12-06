//! The account: its number, the account service and `account.json`. No UI here.
//!
//! The service sits behind a CA-signed reverse proxy, so unlike the exits it is
//! reached with the system's roots (reqwest's `rustls-no-provider` already
//! verifies through the platform). HTTPS only, no redirects, 10 s timeouts.
//! The account number is a credential: it never appears in `Debug` output or
//! in an error string.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::{Method, StatusCode};
use reqwest::header::{AUTHORIZATION, HeaderValue};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
use taus_library::api::{AccountCreated, AccountStatus, ApiError, RedeemVoucher, TicketIssued, TicketRequest};

const TIMEOUT: Duration = Duration::from_secs(10);
const DAY: u64 = 86_400;

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// 20 decimal digits, stored without separators.
const DIGITS: usize = 20;
/// Shown in groups of this many.
const GROUP: usize = 4;
/// The first row of a number shown on two lines: 3 groups.
const FIRST_ROW: usize = 3 * GROUP;

/// The digits of whatever was typed or pasted: spaces, dashes, a trailing newline and
/// anything else fall away, and no more than `DIGITS` are kept.
pub fn digits(input: &str) -> String {
    input.chars().filter(char::is_ascii_digit).take(DIGITS).collect()
}

/// `0000 0000 00`: groups of 4, the last one short. Depends on the digits alone, never on
/// where the cursor was, so the field can be rewritten after every keystroke.
pub fn group(digits: &str) -> String {
    let mut out = String::with_capacity(digits.len() + digits.len() / GROUP);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && i % GROUP == 0 {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Number(String);

impl Number {
    /// Accepts spaces, dashes and line ends between the digits, as people write and paste them.
    pub fn parse(s: &str) -> Option<Self> {
        let digits: String = s.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
        (digits.len() == DIGITS && digits.bytes().all(|b| b.is_ascii_digit())).then_some(Self(digits))
    }

    /// `0000 0000 0000 0000 0000`: 5 groups of 4.
    pub fn grouped(&self) -> String {
        group(&self.0)
    }

    /// `0000 0000 0000` over `0000 0000`, for a size that does not fit on one line.
    pub fn rows(&self) -> [String; 2] {
        let (a, b) = self.0.split_at(FIRST_ROW);
        [group(a), group(b)]
    }

    fn header(&self) -> HeaderValue {
        let mut value = HeaderValue::from_str(&format!("Account {}", self.0)).expect("digits are header-safe");
        value.set_sensitive(true);
        value
    }
}

impl TryFrom<String> for Number {
    type Error = &'static str;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s).ok_or("not a 20-digit account number")
    }
}

impl std::fmt::Debug for Number {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Number(<redacted>)")
    }
}

const DEFAULT_ACCOUNTS_URL: &str = "https://api.tausvpn.net";
const DEFAULT_SITE_URL: &str = "https://tausvpn.net";

fn accounts_url() -> String {
    DEFAULT_ACCOUNTS_URL.into()
}

fn site_url() -> String {
    DEFAULT_SITE_URL.into()
}

/// `account.json`: per-user, unlike the per-exit `config.json`. Optional: the
/// URLs default to the real service, and a file only needs to say what differs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    /// Base URL of the account service.
    #[serde(default = "accounts_url", skip_serializing_if = "is_default_accounts_url")]
    pub accounts_url: String,
    /// Where "Add time" points.
    #[serde(default = "site_url", skip_serializing_if = "is_default_site_url")]
    pub site_url: String,
    /// Absent until the user creates or enters one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<Number>,
    /// The id of the exit the user picked, from the signed exit list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<String>,
}

fn is_default_accounts_url(url: &String) -> bool {
    url == DEFAULT_ACCOUNTS_URL
}

fn is_default_site_url(url: &String) -> bool {
    url == DEFAULT_SITE_URL
}

impl Default for Profile {
    fn default() -> Self {
        Self { accounts_url: accounts_url(), site_url: site_url(), account: None, exit: None }
    }
}

impl Profile {
    fn site_page(&self) -> Option<String> {
        page_url(&self.site_url, "account.html")
    }
}

/// A signed ticket for the exits. Opaque to the client.
#[derive(Clone)]
pub struct Ticket {
    value: Zeroizing<String>,
    /// Unix seconds.
    pub expires: u64,
}

impl Ticket {
    pub fn new(value: impl Into<String>, expires: u64) -> Self {
        Self { value: Zeroizing::new(value.into()), expires }
    }

    /// `Authorization: Ticket <t>`, marked sensitive so it stays out of debug output.
    pub fn header(&self) -> Result<HeaderValue, String> {
        let mut value = HeaderValue::from_str(&format!("Ticket {}", *self.value))
            .map_err(|_| "The account service sent an invalid ticket.".to_string())?;
        value.set_sensitive(true);
        Ok(value)
    }
}

impl std::fmt::Debug for Ticket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ticket").field("value", &"<redacted>").field("expires", &self.expires).finish()
    }
}

// -------------------------------------------------------------- account.json

pub fn path() -> PathBuf {
    crate::tunnel::app_dir("APPDATA", ".config").join("account.json")
}

fn parse(text: &str) -> Result<Profile, String> {
    serde_json::from_str(text).map_err(|e| format!("{} is not valid: {e}", path().display()))
}

fn render(profile: &Profile) -> String {
    serde_json::to_string_pretty(profile).expect("a profile is always serialisable")
}

/// Whether `account.json` may change the service addresses. Release builds always use the
/// built-in ones: a file the user can write must not point the account number elsewhere.
const URLS_CUSTOMISABLE: bool = cfg!(debug_assertions);

/// `profile` with the built-in service addresses, unless `customisable`.
fn lock_urls(profile: Profile, customisable: bool) -> Profile {
    if customisable {
        profile
    } else {
        Profile { accounts_url: accounts_url(), site_url: site_url(), ..profile }
    }
}

/// The defaults if the user has no `account.json` yet.
pub async fn load() -> Result<Profile, String> {
    match tokio::fs::read_to_string(path()).await {
        Ok(text) => parse(&text).map(|p| lock_urls(p, URLS_CUSTOMISABLE)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Profile::default()),
        Err(e) => Err(format!("Could not read {}: {e}", path().display())),
    }
}

/// Writes next to the target, then renames, so a crash leaves the old file.
pub async fn save(profile: Profile) -> Result<(), String> {
    let path = path();
    let tmp = path.with_extension("json.tmp");
    let fail = |e: std::io::Error| format!("Could not save {}: {e}", path.display());
    if let Some(dir) = path.parent() {
        tokio::fs::create_dir_all(dir).await.map_err(fail)?;
    }
    tokio::fs::write(&tmp, render(&profile)).await.map_err(fail)?;
    tokio::fs::rename(&tmp, &path).await.map_err(fail)
}

// ------------------------------------------------------------------- service

pub(crate) fn request(url: &str, method: Method, path: &str, number: Option<&Number>) -> Result<reqwest::RequestBuilder, String> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(TIMEOUT)
        .build()
        .map_err(|e| format!("HTTP client: {e}"))?;
    let request = client.request(method, format!("{}{path}", url.trim_end_matches('/')));
    Ok(match number {
        Some(number) => request.header(AUTHORIZATION, number.header()),
        None => request,
    })
}

/// The network is the problem, not the number. Nothing from the request is repeated.
const UNREACHABLE: &str = "Could not reach the account service. Check your connection.";

/// What the user reads when the service answers with a failure. A 401 is the service saying the
/// number is not an account, which is not the same as not being able to ask.
fn refused(status: StatusCode, error: &str) -> String {
    if status == StatusCode::UNAUTHORIZED {
        "That number isn't an account.".into()
    } else if status == StatusCode::TOO_MANY_REQUESTS {
        match error {
            "tickets" => "Too many new connections in a short time. Try again in half an hour.",
            _ => "Too many attempts. Try again in a few minutes.",
        }
        .into()
    } else {
        format!("The account service refused ({status}): {error}")
    }
}

async fn send<T: DeserializeOwned>(request: reqwest::RequestBuilder) -> Result<T, String> {
    let response = request.send().await.map_err(|_| UNREACHABLE.to_string())?;
    if response.status().is_success() {
        response.json().await.map_err(|e| format!("Unexpected answer from the account service: {e}"))
    } else {
        let status = response.status();
        let error = response.json::<ApiError>().await.map(|e| e.error).unwrap_or_default();
        Err(refused(status, &error))
    }
}

pub async fn create(url: String) -> Result<Number, String> {
    let created: AccountCreated = send(request(&url, Method::POST, "/v1/accounts", None)?).await?;
    Number::parse(&created.number).ok_or_else(|| "The account service sent an invalid account number.".to_string())
}

/// `paid_until`, unix seconds.
pub async fn status(url: String, number: Number) -> Result<u64, String> {
    let status: AccountStatus = send(request(&url, Method::GET, "/v1/accounts/me", Some(&number))?).await?;
    Ok(status.paid_until)
}

/// A new ticket, or with `renew` the same ticket id with a fresh expiry, which
/// is what an exit needs to extend a peer. Whatever comes back is kept for reuse.
pub async fn ticket(url: String, number: Number, renew: Option<Ticket>) -> Result<Ticket, String> {
    let req = request(&url, Method::POST, "/v1/tickets", Some(&number))?;
    let req = match renew {
        Some(old) => req.json(&TicketRequest { renew: Some(old.value.to_string()) }),
        None => req,
    };
    let issued: TicketIssued = send(req).await?;
    let ticket = Ticket::new(issued.ticket, issued.expires);
    remember(&number, &ticket);
    Ok(ticket)
}

/// Renew a ticket with less than this left (the service's grace for renewing is an hour past expiry).
const RENEW_WITHIN: u64 = 3600;
/// Below this a ticket is not worth handing to an exit.
const USABLE_FOR: u64 = 60;

/// The ticket of this run, memory only: tickets are never written to disk. One per account number.
static HELD: Mutex<Option<(Number, Ticket)>> = Mutex::new(None);

fn remember(number: &Number, ticket: &Ticket) {
    *HELD.lock().unwrap_or_else(|e| e.into_inner()) = Some((number.clone(), ticket.clone()));
}

/// Forgets the held ticket: the account number changed or was removed.
pub fn forget_ticket() {
    *HELD.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

#[derive(Debug, PartialEq)]
enum Plan {
    Reuse,
    Renew,
    New,
}

fn plan(held: Option<&Ticket>, now: u64) -> Plan {
    match held {
        Some(t) if t.expires > now + RENEW_WITHIN => Plan::Reuse,
        Some(t) if t.expires > now => Plan::Renew,
        _ => Plan::New,
    }
}

/// The ticket for a connect. Reconnecting reuses the held one, so toggling the VPN costs the
/// service nothing; it asks for a new ticket only when there is none, it has expired, or the
/// number changed.
pub async fn current_ticket(url: String, number: Number) -> Result<Ticket, String> {
    let held = HELD.lock().unwrap_or_else(|e| e.into_inner()).clone().filter(|(n, _)| *n == number);
    obtain(held.map(|(_, t)| t), now(), |renew| ticket(url.clone(), number.clone(), renew)).await
}

async fn obtain<F, Fut>(held: Option<Ticket>, now: u64, fetch: F) -> Result<Ticket, String>
where
    F: Fn(Option<Ticket>) -> Fut,
    Fut: std::future::Future<Output = Result<Ticket, String>>,
{
    match (plan(held.as_ref(), now), held) {
        (Plan::Reuse, Some(t)) => Ok(t),
        (Plan::Renew, Some(t)) => match fetch(Some(t.clone())).await {
            Ok(renewed) => Ok(renewed),
            // Renewals are limited per ticket (and one capped at the paid time cannot be
            // improved): the old ticket still works for now.
            Err(_) if t.expires > now + USABLE_FOR => Ok(t),
            Err(e) => Err(e),
        },
        _ => fetch(None).await,
    }
}

/// The new `paid_until`.
pub async fn redeem(url: String, number: Number, code: String) -> Result<u64, String> {
    let req = request(&url, Method::POST, "/v1/vouchers/redeem", Some(&number))?.json(&RedeemVoucher { code });
    let status: AccountStatus = send(req).await?;
    Ok(status.paid_until)
}

// ------------------------------------------------------------------- website

/// `https://<base host>/<page>`, only for a plain https host, so nothing odd
/// reaches the browser launcher.
fn page_url(base: &str, page: &str) -> Option<String> {
    let host = base.strip_prefix("https://")?.trim_end_matches('/');
    let plain = host.starts_with(|c: char| c.is_ascii_alphanumeric())
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_:/".contains(&b));
    plain.then(|| format!("https://{host}/{page}"))
}

/// Opens the website's account page in the default browser.
pub async fn open_site(profile: Profile) -> Result<(), String> {
    let url = profile.site_page().ok_or("site_url in account.json is not a plain https:// address.")?;
    let launcher = if cfg!(windows) { "explorer" } else { "xdg-open" };
    crate::tunnel::command(launcher)
        .arg(url)
        .spawn()
        .map(drop)
        .map_err(|_| "Could not open the browser.".to_string())
}

// -------------------------------------------------------------------- display

/// "12 days", "5 hours", "Under 1 hour"; `None` once the time has run out.
pub fn time_left(paid_until: u64, now: u64) -> Option<String> {
    let secs = paid_until.checked_sub(now).filter(|s| *s > 0)?;
    let (n, unit) = match secs {
        s if s >= DAY => (s / DAY, "day"),
        s if s >= 3600 => (secs / 3600, "hour"),
        _ => return Some("Under 1 hour".into()),
    };
    Some(format!("{n} {unit}{}", if n == 1 { "" } else { "s" }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NUMBER: &str = "12345678901234567890";

    #[test]
    fn numbers_are_normalised_and_grouped() {
        for input in [NUMBER, "1234 5678 9012 3456 7890", "1234-5678-9012-3456-7890", " 1234  5678-9012 3456 7890 "] {
            assert_eq!(Number::parse(input).unwrap().0, NUMBER, "{input:?}");
        }
        assert_eq!(Number::parse(NUMBER).unwrap().grouped(), "1234 5678 9012 3456 7890");
        for bad in ["", "123", "1234567890123456", "123456789012345678901", "1234 5678 9012 3456 789x", "1234_5678_9012_3456_7890", "１２３４５６７８９０１２３４５６７８９０"] {
            assert!(Number::parse(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn pasted_text_is_reduced_to_digits() {
        for input in ["1234 5678 9012 3456 7890
", "1234-5678-9012-3456-7890

", "  1234	5678 9012 3456 7890 ", "Account: 12345678901234567890"] {
            assert_eq!(digits(input), NUMBER, "{input:?}");
            assert!(Number::parse(input.trim_start_matches("Account: ")).is_some(), "{input:?}");
        }
        assert_eq!(digits(""), "");
        assert_eq!(digits("12ab-34"), "1234");
        assert_eq!(digits("123456789012345678901234"), NUMBER, "no more than 20");
        assert_eq!(digits("１２３"), "", "only ASCII digits");
        assert!(Number::parse("1234 5678 9012 3456 7890
").is_some());
    }

    #[test]
    fn grouping_depends_on_the_digits_alone() {
        let expected = ["", "1", "1234", "1234 5", "1234 5678", "1234 5678 9", "1234 5678 9012 3456 7890"];
        for (n, want) in [0, 1, 4, 5, 8, 9, 20].into_iter().zip(expected) {
            assert_eq!(group(&NUMBER[..n]), want);
        }
        // Whatever the old text looked like, the same digits give the same text.
        for typed in ["1234 56", "1234-56", "123456", "12 34 56"] {
            assert_eq!(group(&digits(typed)), "1234 56");
        }
    }

    #[test]
    fn a_number_is_split_in_two_rows() {
        assert_eq!(Number::parse(NUMBER).unwrap().rows(), ["1234 5678 9012", "3456 7890"]);
    }

    #[test]
    fn the_service_answers_are_told_apart() {
        assert_eq!(refused(StatusCode::UNAUTHORIZED, "whatever"), "That number isn't an account.");
        assert!(refused(StatusCode::INTERNAL_SERVER_ERROR, "boom").contains("500"));
        let slow = refused(StatusCode::TOO_MANY_REQUESTS, "too many attempts, try later");
        assert_eq!(slow, "Too many attempts. Try again in a few minutes.");
        assert!(refused(StatusCode::TOO_MANY_REQUESTS, "tickets").contains("half an hour"));
        assert!(!slow.contains("429") && !slow.contains(char::from_u32(0x2014).unwrap()));
        assert!(!UNREACHABLE.contains("isn't an account"), "the network is not the number");
    }

    #[test]
    fn a_release_build_ignores_the_urls_in_account_json() {
        let p = parse(r#"{"account":"12345678901234567890","accounts_url":"https://evil","site_url":"https://evil","exit":"no-osl-1"}"#).unwrap();
        let locked = lock_urls(p.clone(), false);
        assert_eq!((locked.accounts_url.as_str(), locked.site_url.as_str()), (DEFAULT_ACCOUNTS_URL, DEFAULT_SITE_URL));
        assert_eq!((&locked.account, &locked.exit), (&p.account, &p.exit), "the rest is kept");
        assert_eq!(lock_urls(p.clone(), true), p);
        assert_eq!(URLS_CUSTOMISABLE, cfg!(debug_assertions));
    }

    #[test]
    fn profile_round_trips() {
        let profile = Profile {
            accounts_url: "https://api.example.com".into(),
            site_url: "https://example.com".into(),
            account: Number::parse(NUMBER),
            exit: Some("no-osl-1".into()),
        };
        assert_eq!(parse(&render(&profile)).unwrap(), profile);
        let bare = Profile { account: None, ..profile };
        assert!(!render(&bare).contains("account\""));
        // The defaults are not written, so a saved file doesn't pin them.
        let text = render(&Profile::default());
        assert_eq!(text.trim(), "{}");
        assert_eq!(parse(&text).unwrap(), Profile::default());
    }

    #[test]
    fn defaults_point_at_the_real_service() {
        let p = parse("{}").unwrap();
        assert_eq!(p.accounts_url, "https://api.tausvpn.net");
        assert_eq!(p.site_page().unwrap(), "https://tausvpn.net/account.html");
        let p = parse(r#"{"accounts_url":"https://a"}"#).unwrap();
        assert_eq!((p.accounts_url.as_str(), p.site_url.as_str()), ("https://a", "https://tausvpn.net"));
    }

    #[test]
    fn profile_accepts_a_written_number_and_rejects_a_bad_one() {
        let p = parse(r#"{"account":"1234-5678-9012-3456-7890","accounts_url":"https://a"}"#).unwrap();
        assert_eq!(p.account, Number::parse(NUMBER));
        let err = parse(r#"{"account":"12","accounts_url":"https://a"}"#).unwrap_err();
        assert!(!err.contains("\"12\""), "{err}");
        assert_eq!(parse(r#"{"account":"12345678901234567890"}"#).unwrap().accounts_url, "https://api.tausvpn.net");
    }

    #[test]
    fn secrets_stay_out_of_debug() {
        let profile = Profile { account: Number::parse(NUMBER), ..Profile::default() };
        assert!(!format!("{profile:?}").contains(NUMBER));
        assert!(!format!("{:?}", Number::parse(NUMBER)).contains("1234"));
        let ticket = Ticket::new("s3cret.sig", 5);
        let shown = format!("{ticket:?}");
        assert!(!shown.contains("s3cret") && shown.contains("<redacted>") && shown.contains('5'));
        assert!(ticket.header().unwrap().is_sensitive());
        assert!(Number::parse(NUMBER).unwrap().header().is_sensitive());
    }

    #[test]
    fn a_bad_ticket_is_an_error_without_its_text() {
        let err = Ticket::new("bad\nvalue", 1).header().unwrap_err();
        assert!(!err.contains("bad"));
    }

    #[test]
    fn time_left_reads_naturally() {
        let at = |secs| time_left(1_000 + secs, 1_000);
        assert_eq!(at(12 * DAY + 5).as_deref(), Some("12 days"));
        assert_eq!(at(DAY).as_deref(), Some("1 day"));
        assert_eq!(at(DAY - 1).as_deref(), Some("23 hours"));
        assert_eq!(at(3600).as_deref(), Some("1 hour"));
        assert_eq!(at(3599).as_deref(), Some("Under 1 hour"));
        assert_eq!(at(1).as_deref(), Some("Under 1 hour"));
        assert_eq!(at(0), None);
        assert_eq!(time_left(5, 1_000), None);
    }

    #[test]
    fn only_plain_https_hosts_are_opened() {
        assert_eq!(page_url("https://example.com/", "account.html").as_deref(), Some("https://example.com/account.html"));
        assert_eq!(page_url("https://a.b:8443", "x").as_deref(), Some("https://a.b:8443/x"));
        for bad in ["http://example.com", "example.com", "https://", "https:///x", "https://a b", "https://a\"b", "https://a&calc", "file:///c:/x", "https://a?x=1"] {
            assert!(page_url(bad, "x").is_none(), "{bad:?}");
        }
    }

    fn run<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(f)
    }

    #[test]
    fn plans_follow_the_time_left() {
        let t = |expires| Ticket::new("t", expires);
        assert_eq!(plan(None, 100), Plan::New);
        assert_eq!(plan(Some(&t(100)), 100), Plan::New);
        assert_eq!(plan(Some(&t(100 + RENEW_WITHIN)), 100), Plan::Renew);
        assert_eq!(plan(Some(&t(101 + RENEW_WITHIN)), 100), Plan::Reuse);
    }

    #[test]
    fn many_connects_make_one_ticket_request() {
        use std::cell::Cell;
        let asked = Cell::new(0);
        let fetch = |renew: Option<Ticket>| {
            assert!(renew.is_none());
            asked.set(asked.get() + 1);
            async { Ok(Ticket::new("t", 12 * 3600)) }
        };
        let mut held = None;
        for _ in 0..25 {
            held = Some(run(obtain(held.take(), 0, &fetch)).unwrap());
        }
        assert_eq!(asked.get(), 1);
    }

    #[test]
    fn a_failed_renewal_keeps_the_ticket_while_it_lasts() {
        let fail = |_| async { Err::<Ticket, _>("no".to_string()) };
        assert_eq!(run(obtain(Some(Ticket::new("t", 1800)), 0, fail)).unwrap().expires, 1800);
        assert!(run(obtain(Some(Ticket::new("t", 1800)), 1790, fail)).is_err());
    }
}
