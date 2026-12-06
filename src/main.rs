//! State and logic. No layout, colours or page navigation here: `ui` reads
//! `App` to draw the window and sends a `Message` back when the user acts.

// No console window behind the GUI in release builds. Nothing here prints: errors reach the user through `App`.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod account;
mod driver;
mod exits;
mod icon;
mod legacy;
mod single;
mod tunnel;
mod ui;
mod vpns;

use std::time::{Duration, Instant, SystemTime};

use iced::event::{self, Event, Status};
use iced::keyboard::{self, Key, key::Named};
use iced::widget::{Id, operation};
use iced::{Subscription, Task};

use account::{Number, Profile, Ticket};
use taus_library::exits::{Exit, MAX_AGE};
use tunnel::Config;

/// The one account-number field: on the first-run screen, or on the Account page when switching.
const ENTRY: Id = Id::new("account-entry");

/// How often to look for other VPNs while not connected.
const VPN_SCAN_EVERY: Duration = Duration::from_secs(5);


/// The start-up answers `App::waiting` counts.
const START_WAITS: u8 = 4;

/// Mbit/s moved by `bytes` over `dt`. A counter that went backwards counts as nothing.
fn mbit(before: u64, after: u64, dt: Duration) -> f64 {
    let secs = dt.as_secs_f64();
    if secs <= 0.0 { 0.0 } else { after.saturating_sub(before) as f64 * 8.0 / 1e6 / secs }
}

/// One decimal under 10, whole numbers above.
fn speed(mbit: f64) -> String {
    if mbit < 9.95 { format!("{mbit:.1}") } else { format!("{mbit:.0}") }
}

/// Replacing the account number on the Account page. The old number stays in place until
/// the new one has been accepted by the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Switch {
    #[default]
    Off,
    /// Asked "are you sure?"
    Confirm,
    /// The field for the new number is open.
    Entering,
}

#[derive(Default)]
struct App {
    /// The verified exit list: the last good cache, then the fresh one.
    exits: Vec<Exit>,
    /// `issued_at` of `exits`. The list is dropped once it is older than `MAX_AGE`.
    exits_issued: u64,
    /// Id of the exit the user picked (from `account.json`). Gone from the list: Connect is
    /// refused until another is picked. With nothing saved the first exit is used.
    selected: Option<String>,
    /// A developer's `config.json`. Debug builds only; if present it wins over the list.
    over: Option<Config>,
    /// Why there is no exit list. Only kept while the list is empty.
    exits_error: Option<String>,
    /// The fresh list has been asked for, successfully or not.
    exits_fetched: bool,
    connected_at: Option<Instant>,
    /// Start-up answers still to come (cleanup, profile, exit cache, override). The window
    /// stays hidden until they are in, so it opens on its settled layout.
    waiting: u8,
    /// Last byte counters (rx, tx) and when they were read, while connected.
    counters: Option<(u64, u64, Instant)>,
    /// Down and up in Mbit/s, from the last two counter reads.
    rates: (f64, f64),
    elapsed: Duration,
    /// The live tunnel, if any. `connected_at` is set with it.
    session: Option<tunnel::Session>,
    /// A connect, disconnect or the start-up cleanup is in flight; the toggle
    /// ignores presses.
    busy: bool,
    /// A note about another VPN that is up, shown while not connected. Advice only.
    other_vpn: Option<String>,
    /// Why the last connect or disconnect failed.
    error: Option<String>,
    /// A Quit has been accepted. Once the work in flight ends, the tunnel (if
    /// any) is taken down and the app exits. Later Quits do nothing.
    quitting: bool,
    /// `account.json`, if the user has one.
    profile: Option<Profile>,
    /// Unix seconds, from the account service. `None` until it has answered.
    paid_until: Option<u64>,
    /// Why the last account action failed. Never holds the account number.
    account_error: Option<String>,
    /// Why the last ticket renewal failed. The tunnel stays up; it is retried.
    refresh_warning: Option<String>,
    /// What the account-number field holds: digits only, at most 20. The UI groups them.
    account_input: String,
    voucher_input: String,
    /// A number was just created and has not yet been marked as written down.
    fresh: bool,
    /// The number was put on the clipboard. Cleared when the number changes.
    copied: bool,
    switch: Switch,
}

#[derive(Debug, Clone)]
enum Message {
    ToggleConnection,
    SelectExit(String),
    /// The cached exit list, if it is there and still verifies.
    ExitsLoaded(Option<exits::Loaded>),
    ExitsFetched(Result<exits::Loaded, String>),
    /// Time to fetch the list again and check the age of the one in hand.
    ExitsRefresh,
    OverrideLoaded(Result<Option<Config>, String>),
    ExitSaved(Result<(), String>),
    Tick(Instant),
    /// The live tunnel's (rx, tx) bytes, if they could be read.
    Counters(Option<(u64, u64)>),
    Connected(Result<tunnel::Session, String>),
    Disconnected(Result<(), String>),
    /// Time to look at the live tunnel's handshake.
    Watch,
    Handshake(Result<Option<SystemTime>, String>),
    /// The watchdog took the tunnel down for this reason.
    WatchdogDown(&'static str, Result<(), String>),
    /// Time to look for other VPNs that are up.
    ScanVpns,
    VpnsScanned(Option<String>),
    /// What an earlier run left is gone, or why it could not be removed.
    Cleaned(Result<(), String>),
    ProfileLoaded(Result<Profile, String>),
    StatusLoaded(Result<u64, String>),
    /// Typed or pasted text for the account-number field, in any format.
    AccountInput(String),
    VoucherInput(String),
    CreateAccount,
    /// The number is on the clipboard.
    Copy,
    /// The new number has been written down; on to the home screen.
    Written,
    AskSwitch,
    ConfirmSwitch,
    CancelSwitch,
    /// Tab moves between fields, Shift+Tab back.
    FocusMove { back: bool },
    Created(Result<Number, String>),
    /// The typed account number, to be checked with the service.
    EnterAccount(String),
    Entered(Result<(Number, u64), String>),
    /// Result of writing `account.json` after a create or enter.
    AccountSaved(Result<(), String>),
    RedeemVoucher(String),
    Redeemed(Result<u64, String>),
    /// Time to see whether the ticket needs renewing.
    RefreshCheck,
    TicketRefreshed(Result<Ticket, String>),
    OpenSite,
    Opened(Result<(), String>),
    Quit,
}

impl App {
    /// Busy until `Cleaned` arrives, so Connect cannot race the cleanup.
    fn new() -> Self {
        App { busy: true, waiting: START_WAITS, ..App::default() }
    }

    /// Why Connect is refused, if it is. An unknown `paid_until` is not a
    /// reason: the service has the last word when the ticket is asked for.
    fn connect_refusal(&self, now: u64) -> Option<String> {
        if self.account().is_none() {
            Some("No account. Create one or enter your account number.".into())
        } else if self.expired(now) {
            Some("No time left. Add time on the Account page.".into())
        } else if self.target().is_none() {
            Some(self.no_exit())
        } else {
            None
        }
    }

    /// Why there is no exit to connect to.
    fn no_exit(&self) -> String {
        match self.exit_gone() {
            Some(id) => format!("Your exit {id} is no longer offered, pick another."),
            None => self
                .exits_error
                .clone()
                .unwrap_or_else(|| "No exit to connect to yet. Check your connection and restart.".into()),
        }
    }

    /// The saved exit's id, if the list is there and no longer has it. Shown, so only plain
    /// characters of a plausible length.
    fn exit_gone(&self) -> Option<String> {
        let id = self.selected.as_deref().filter(|_| !self.exits.is_empty() && self.exit().is_none())?;
        Some(id.chars().filter(char::is_ascii_graphic).take(32).collect())
    }

    /// Drops a list that has outlived `MAX_AGE`, so a long-running app does not connect by it.
    fn age_out(&mut self, now: u64) {
        if !self.exits.is_empty() && now.saturating_sub(self.exits_issued) > MAX_AGE {
            self.exits.clear();
            self.exits_error = Some("The exit list is out of date. Check your connection and your clock.".into());
        }
    }

    /// Fetches the list again, if there is a service to ask.
    fn fetch_exits(&self) -> Task<Message> {
        match &self.profile {
            Some(p) => Task::perform(exits::fetch(p.accounts_url.clone()), Message::ExitsFetched),
            None => Task::none(),
        }
    }

    /// Where Connect goes: the developer override (debug builds), else the selected exit.
    fn target(&self) -> Option<Config> {
        exits::target(self.over.as_ref(), &self.exits, self.selected.as_deref())
    }

    /// The selected exit: `None` while the list is missing or no longer has the saved choice.
    fn exit(&self) -> Option<&Exit> {
        exits::select(&self.exits, self.selected.as_deref())
    }

    fn expired(&self, now: u64) -> bool {
        self.paid_until.is_some_and(|p| p <= now)
    }

    /// The profile is read and holds no number: the home screen asks for one.
    fn first_run(&self) -> bool {
        self.profile.as_ref().is_some_and(|p| p.account.is_none())
    }

    fn account(&self) -> Option<&Number> {
        self.profile.as_ref()?.account.as_ref()
    }

    /// The service address and number, for a call that needs both.
    fn credentials(&self) -> Option<(String, Number)> {
        let profile = self.profile.as_ref()?;
        Some((profile.accounts_url.clone(), profile.account.clone()?))
    }

    /// A finished piece of busy work: free the toggle, or carry on quitting.
    fn idle(&mut self) -> Task<Message> {
        self.busy = false;
        if self.quitting { self.finish_quit() } else { Task::none() }
    }

    /// Writes the profile, which now holds a number, then ends the busy work.
    fn save(&self) -> Task<Message> {
        match self.profile.clone() {
            Some(profile) => Task::perform(account::save(profile), Message::AccountSaved),
            None => Task::none(),
        }
    }

    fn status(&self) -> Task<Message> {
        match self.credentials() {
            Some((url, number)) => Task::perform(account::status(url, number), Message::StatusLoaded),
            None => Task::none(),
        }
    }

    /// Renews the ticket if it is due. Counts as busy, so a disconnect cannot
    /// cross the renewal on its way to the exit.
    fn refresh(&mut self) -> Task<Message> {
        let (Some(session), Some(profile)) = (&self.session, &self.profile) else { return Task::none() };
        if self.busy || self.quitting || !tunnel::refresh_due(session.ticket.expires, self.paid_until, account::now()) {
            return Task::none();
        }
        self.busy = true;
        Task::perform(tunnel::refresh(session.clone(), profile.clone()), Message::TicketRefreshed)
    }

    /// Takes the tunnel down, if there is one, then exits.
    fn finish_quit(&mut self) -> Task<Message> {
        match self.session.take() {
            Some(session) => {
                self.busy = true;
                Task::perform(tunnel::disconnect(session), |_| ()).then(|_| iced::exit())
            }
            None => iced::exit(),
        }
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        if matches!(
            message,
            Message::Cleaned(_) | Message::ProfileLoaded(_) | Message::ExitsLoaded(_) | Message::OverrideLoaded(_)
        ) {
            self.waiting = self.waiting.saturating_sub(1);
        }
        match message {
            Message::ToggleConnection => {
                if self.busy {
                    return Task::none();
                }
                self.error = None;
                let Some(session) = self.session.clone() else {
                    let now = account::now();
                    self.age_out(now);
                    if let Some(why) = self.connect_refusal(now) {
                        // Expiry is already on the plate; anything else is shown as the error.
                        self.error = (!self.expired(now)).then_some(why);
                        return Task::none();
                    }
                    let (Some(profile), Some(config)) = (self.profile.clone(), self.target()) else { return Task::none() };
                    self.busy = true;
                    return Task::perform(tunnel::connect(profile, config), Message::Connected);
                };
                self.busy = true;
                return Task::perform(tunnel::disconnect(session), Message::Disconnected);
            }
            Message::Connected(result) => {
                self.busy = false;
                match result {
                    Ok(session) => {
                        self.session = Some(session);
                        self.connected_at = Some(Instant::now());
                        self.elapsed = Duration::ZERO;
                        self.counters = None;
                        self.rates = (0.0, 0.0);
                    }
                    Err(e) => self.error = Some(e),
                }
                if self.quitting {
                    return self.finish_quit();
                }
            }
            Message::Disconnected(result) => {
                self.busy = false;
                self.session = None;
                self.connected_at = None;
                self.elapsed = Duration::ZERO;
                self.counters = None;
                self.rates = (0.0, 0.0);
                self.error = result.err();
                self.refresh_warning = None;
                if self.quitting {
                    return iced::exit();
                }
            }
            Message::Watch => {
                if self.session.is_some() && !self.busy {
                    return Task::perform(tunnel::last_handshake(), Message::Handshake);
                }
            }
            Message::Handshake(result) => {
                // An unreadable handshake keeps the tunnel: only a clear sign takes it down.
                let (Some(session), Some(start), Ok(last)) = (self.session.clone(), self.connected_at, result) else {
                    return Task::none();
                };
                if self.busy {
                    return Task::none();
                }
                if let tunnel::Verdict::TearDown(why) = tunnel::watch(start.elapsed(), last, SystemTime::now()) {
                    self.busy = true;
                    return Task::perform(tunnel::disconnect(session), move |r| Message::WatchdogDown(why, r));
                }
            }
            Message::WatchdogDown(why, result) => {
                let _ = self.update(Message::Disconnected(result));
                self.error = Some(why.into());
            }
            Message::ScanVpns => {
                return Task::perform(
                    async { tokio::task::spawn_blocking(|| vpns::warning(&vpns::up())).await.unwrap_or(None) },
                    Message::VpnsScanned,
                );
            }
            Message::VpnsScanned(note) => self.other_vpn = note,
            Message::Cleaned(result) => {
                self.busy = false;
                self.error = result.err();
                if self.quitting {
                    return self.finish_quit();
                }
            }
            Message::ProfileLoaded(result) => {
                let mut fetch = Task::none();
                match result {
                    Ok(profile) => {
                        self.selected = profile.exit.clone();
                        self.profile = Some(profile);
                        fetch = self.fetch_exits();
                    }
                    Err(e) => self.account_error = Some(e),
                }
                let focus = if self.first_run() { operation::focus(ENTRY) } else { Task::none() };
                return Task::batch([self.status(), fetch, focus]);
            }
            Message::StatusLoaded(result) => match result {
                Ok(paid_until) => {
                    self.paid_until = Some(paid_until);
                    self.account_error = None;
                }
                Err(e) => self.account_error = Some(e),
            },
            Message::AccountInput(s) => {
                self.account_input = account::digits(&s);
                self.account_error = None;
                // The field is rewritten with spaces in it; the caret goes to the end.
                return operation::move_cursor_to_end(ENTRY);
            }
            Message::Copy => {
                if let Some(text) = self.account().map(Number::grouped) {
                    self.copied = true;
                    return iced::clipboard::write(text);
                }
            }
            Message::Written => self.fresh = false,
            Message::AskSwitch => {
                if self.busy || self.account().is_none() {
                    return Task::none();
                }
                self.account_error = None;
                if self.session.is_some() {
                    self.account_error = Some("Disconnect before you use a different number.".into());
                } else {
                    self.switch = Switch::Confirm;
                }
            }
            Message::ConfirmSwitch => {
                if self.switch == Switch::Confirm {
                    self.switch = Switch::Entering;
                    self.account_input.clear();
                    return operation::focus(ENTRY);
                }
            }
            Message::CancelSwitch => {
                // Not mid-check: the answer would still arrive and be acted on.
                if !self.busy {
                    self.switch = Switch::Off;
                    self.account_input.clear();
                    self.account_error = None;
                }
            }
            Message::FocusMove { back } => {
                return if back { operation::focus_previous() } else { operation::focus_next() };
            }
            Message::VoucherInput(s) => self.voucher_input = s,
            Message::CreateAccount => {
                let Some(url) = self.profile.as_ref().map(|p| p.accounts_url.clone()) else {
                    return Task::none(); // the profile is still loading
                };
                if self.busy || self.account().is_some() {
                    return Task::none();
                }
                self.busy = true;
                self.account_error = None;
                return Task::perform(account::create(url), Message::Created);
            }
            Message::Created(result) => match result {
                Ok(number) => {
                    let save = self.adopt_account(number, 0);
                    self.fresh = true;
                    return save;
                }
                Err(e) => {
                    self.account_error = Some(e);
                    return self.idle();
                }
            },
            Message::EnterAccount(input) => {
                let Some(number) = Number::parse(&input) else {
                    self.account_error = Some("An account number has 20 digits.".into());
                    return Task::none();
                };
                let Some(url) = self.profile.as_ref().map(|p| p.accounts_url.clone()) else {
                    return Task::none(); // the profile is still loading
                };
                // With an account, only the "use a different number" field gets here.
                if self.busy || (self.account().is_some() && self.switch != Switch::Entering) {
                    return Task::none();
                }
                self.busy = true;
                self.account_error = None;
                // Only a number the service knows is kept.
                let check = account::status(url, number.clone());
                return Task::perform(check, move |r| Message::Entered(r.map(|paid_until| (number, paid_until))));
            }
            Message::Entered(result) => match result {
                Ok((number, paid_until)) => return self.adopt_account(number, paid_until),
                Err(e) => {
                    self.account_error = Some(e);
                    return self.idle();
                }
            },
            Message::AccountSaved(result) => {
                self.account_error = result.err();
                return self.idle();
            }
            Message::RedeemVoucher(code) => {
                let (Some((url, number)), false) = (self.credentials(), self.busy || code.trim().is_empty()) else {
                    return Task::none();
                };
                self.busy = true;
                self.account_error = None;
                return Task::perform(account::redeem(url, number, code.trim().to_string()), Message::Redeemed);
            }
            Message::Redeemed(result) => {
                match result {
                    Ok(paid_until) => {
                        self.paid_until = Some(paid_until);
                        self.voucher_input.clear();
                    }
                    Err(e) => self.account_error = Some(e),
                }
                return self.idle();
            }
            Message::RefreshCheck => return self.refresh(),
            Message::TicketRefreshed(result) => {
                match result {
                    Ok(ticket) => {
                        if let Some(session) = &mut self.session {
                            session.ticket = ticket;
                        }
                        self.refresh_warning = None;
                    }
                    // The tunnel stays up; the next check retries.
                    Err(e) => self.refresh_warning = Some(e),
                }
                return self.idle();
            }
            Message::OpenSite => {
                if let Some(profile) = self.profile.clone() {
                    return Task::perform(account::open_site(profile), Message::Opened);
                }
            }
            Message::Opened(result) => self.account_error = result.err(),
            Message::ExitsLoaded(list) => {
                // The fresh list may have won the race already.
                if let Some(list) = list.filter(|_| self.exits.is_empty()) {
                    (self.exits, self.exits_issued) = (list.exits, list.issued_at);
                    self.age_out(account::now());
                }
            }
            Message::ExitsFetched(result) => {
                self.exits_fetched = true;
                match result {
                    Ok(list) => {
                        (self.exits, self.exits_issued) = (list.exits, list.issued_at);
                        self.exits_error = None;
                    }
                    Err(e) => self.exits_error = self.exits.is_empty().then_some(e),
                }
            }
            Message::ExitsRefresh => {
                self.age_out(account::now());
                return self.fetch_exits();
            }
            Message::OverrideLoaded(result) => {
                match result {
                    Ok(over) => self.over = tunnel::effective_override(tunnel::OVERRIDE_ALLOWED, over),
                    Err(e) => self.error = Some(e),
                }
            }
            Message::SelectExit(id) => {
                // The tunnel in use is not moved: pick another exit after disconnecting.
                if self.session.is_some() || !self.exits.iter().any(|e| e.id == id) {
                    return Task::none();
                }
                // One ticket id per exit, so sessions on different exits are not linked.
                if self.selected.as_ref() != Some(&id) {
                    account::forget_ticket();
                }
                self.selected = Some(id.clone());
                if let Some(profile) = &mut self.profile {
                    profile.exit = Some(id);
                    return Task::perform(account::save(profile.clone()), Message::ExitSaved);
                }
            }
            // Not `AccountSaved`: that one ends busy work, and this was never busy.
            Message::ExitSaved(result) => self.account_error = result.err(),
            Message::Tick(now) => {
                if let Some(start) = self.connected_at {
                    self.elapsed = now - start;
                    return Task::perform(tunnel::counters(), Message::Counters);
                }
            }
            Message::Counters(read) => {
                if let (Some(_), Some((rx, tx))) = (self.connected_at, read) {
                    let now = Instant::now();
                    if let Some((prx, ptx, at)) = self.counters {
                        self.rates = (mbit(prx, rx, now - at), mbit(ptx, tx, now - at));
                    }
                    self.counters = Some((rx, tx, now));
                }
            }
            // Never leave a tunnel running behind a closed window.
            Message::Quit => {
                if self.quitting {
                    return Task::none();
                }
                self.quitting = true;
                // Work in flight finishes the quit when its result arrives.
                return if self.busy { Task::none() } else { self.finish_quit() };
            }
        }
        Task::none()
    }

    /// Remembers a new or confirmed account number and writes it to disk.
    /// Still busy until the write is done, so a Quit cannot lose the number.
    fn adopt_account(&mut self, number: Number, paid_until: u64) -> Task<Message> {
        account::forget_ticket();
        if let Some(profile) = &mut self.profile {
            profile.account = Some(number);
        }
        self.paid_until = Some(paid_until);
        self.account_input.clear();
        self.error = None;
        (self.fresh, self.copied, self.switch) = (false, false, Switch::Off);
        self.save()
    }

    /// Removes what a crash or an earlier version left, and looks for the user's
    /// account and what is left on it.
    fn start() -> Task<Message> {
        Task::batch([
            Task::perform(tunnel::cleanup(), Message::Cleaned),
            Task::done(Message::ScanVpns),
            Task::perform(exits::cached(), Message::ExitsLoaded),
            Task::perform(tunnel::load_override(), Message::OverrideLoaded),
            Task::perform(account::load(), Message::ProfileLoaded),
        ])
    }

    fn subscription(&self) -> Subscription<Message> {
        let (ticks, renewals, watch) = match self.connected_at {
            Some(_) => (
                iced::time::every(Duration::from_secs(1)).map(Message::Tick),
                iced::time::every(tunnel::REFRESH_EVERY).map(|_| Message::RefreshCheck),
                iced::time::every(tunnel::WATCH_EVERY).map(|_| Message::Watch),
            ),
            None => (Subscription::none(), Subscription::none(), Subscription::none()),
        };
        // Before connecting, so the note appears and goes when the user turns the other VPN on or off.
        let scan = if self.session.is_none() { iced::time::every(VPN_SCAN_EVERY).map(|_| Message::ScanVpns) } else { Subscription::none() };
        let list = iced::time::every(exits::REFETCH_EVERY).map(|_| Message::ExitsRefresh);
        // The window's X button, which would otherwise exit with the tunnel up.
        let close = iced::window::close_requests().map(|_| Message::Quit);
        let tab = event::listen_with(|event, status, _| match (event, status) {
            (Event::Keyboard(keyboard::Event::KeyPressed { key: Key::Named(Named::Tab), modifiers, .. }), Status::Ignored) => {
                Some(Message::FocusMove { back: modifiers.shift() })
            }
            _ => None,
        });
        Subscription::batch([ticks, renewals, watch, scan, list, close, tab])
    }
}

fn main() -> iced::Result {
    // Before anything else: the start-up cleanup would take down the running instance's tunnel.
    let Some(_single) = single::acquire() else {
        single::tell_running();
        return Ok(());
    };
    // aws-lc-rs, not ring: it offers the hybrid X25519MLKEM768 exchange for the exit API, whose
    // answer carries the tunnel's pre-shared key.
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("install aws-lc-rs crypto provider");
    ui::run()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rates_in_mbit_per_second() {
        let s = Duration::from_secs(1);
        assert_eq!(mbit(0, 125_000, s), 1.0);
        assert_eq!(mbit(1_000, 1_000 + 2_500_000, Duration::from_secs(2)), 10.0);
        assert_eq!(mbit(500, 100, s), 0.0, "counter went backwards");
        assert_eq!(mbit(0, 100, Duration::ZERO), 0.0);
        assert_eq!((speed(0.0), speed(1.26), speed(9.94), speed(9.96), speed(123.4)), ("0.0".into(), "1.3".into(), "9.9".into(), "10".into(), "123".into()));
    }

    #[test]
    fn the_window_waits_for_the_four_start_answers() {
        let mut app = App::new();
        assert_eq!(app.waiting, START_WAITS);
        let _ = app.update(Message::Cleaned(Ok(())));
        let _ = app.update(Message::ExitsLoaded(None));
        let _ = app.update(Message::OverrideLoaded(Ok(None)));
        assert_ne!(app.waiting, 0);
        let _ = app.update(Message::ProfileLoaded(Err("x".into())));
        assert_eq!(app.waiting, 0);
    }

    fn session() -> tunnel::Session {
        tunnel::Session {
            public_key: "k".into(),
            address: "10.8.0.2/32".into(),
            endpoint: "203.0.113.5:51820".into(),
            config: config("203.0.113.5"),
            ticket: Ticket::new("t", account::now() + 12 * 3600),
        }
    }

    fn config(ip: &str) -> Config {
        Config { api_url: format!("https://{ip}:8443"), api_cert: "c".into(), wg_endpoint: Some(format!("{ip}:51820")) }
    }

    /// A list issued just now.
    fn loaded(exits: Vec<Exit>) -> exits::Loaded {
        exits::Loaded { issued_at: account::now(), exits }
    }

    fn give_exits(app: &mut App, exits: Vec<Exit>) {
        (app.exits, app.exits_issued) = (exits, account::now());
    }

    fn exit(id: &str, ip: &str) -> Exit {
        Exit {
            id: id.into(),
            country: "NO".into(),
            city: "Oslo".into(),
            api_url: format!("https://{ip}:8443"),
            api_cert: "c".into(),
            wg_endpoint: format!("{ip}:51820"),
        }
    }

    /// Settled, with an account and two exits.
    fn ready() -> App {
        let mut app = settled(false);
        app.profile = Some(profile(true));
        give_exits(&mut app, vec![exit("no-osl-1", "203.0.113.5"), exit("se-sto-1", "203.0.113.6")]);
        app
    }

    const NUMBER: &str = "12345678901234567890";

    fn profile(account: bool) -> Profile {
        Profile { accounts_url: "https://a".into(), account: account.then(|| Number::parse(NUMBER).unwrap()), ..Profile::default() }
    }

    /// Settled, with an account, paid until `paid_until`, and a tunnel up whose ticket ends at `expires`.
    fn connected(paid_until: u64, expires: u64) -> App {
        let mut app = settled(true);
        app.profile = Some(profile(true));
        app.paid_until = Some(paid_until);
        app.session.as_mut().unwrap().ticket = Ticket::new("t", expires);
        app
    }

    /// An app past its start-up cleanup, with a tunnel up if `up`.
    fn settled(up: bool) -> App {
        let mut app = App::new();
        let _ = app.update(Message::Cleaned(Ok(())));
        if up {
            app.session = Some(session());
            app.connected_at = Some(Instant::now());
        }
        app
    }

    #[test]
    fn the_watchdog_tears_down_and_says_why() {
        let mut app = settled(true);
        // No handshake long after connecting.
        app.connected_at = Instant::now().checked_sub(Duration::from_secs(30));
        assert!(app.update(Message::Handshake(Ok(None))).units() > 0);
        assert!(app.busy);
        let _ = app.update(Message::WatchdogDown(tunnel::UNREACHABLE, Ok(())));
        assert!(!app.busy && app.session.is_none() && app.connected_at.is_none());
        assert_eq!(app.error.as_deref(), Some(tunnel::UNREACHABLE));
    }

    #[test]
    fn the_watchdog_keeps_a_healthy_or_unreadable_tunnel() {
        let mut app = settled(true);
        app.connected_at = Instant::now().checked_sub(Duration::from_secs(30));
        assert_eq!(app.update(Message::Handshake(Ok(Some(SystemTime::now())))).units(), 0);
        assert_eq!(app.update(Message::Handshake(Err("x".into()))).units(), 0);
        assert!(!app.busy && app.session.is_some());
    }

    #[test]
    fn starts_busy_until_cleaned() {
        let mut app = App::new();
        assert!(app.busy);
        assert_eq!(app.update(Message::ToggleConnection).units(), 0, "connect must wait for the cleanup");
        let _ = app.update(Message::Cleaned(Ok(())));
        assert!(!app.busy && app.error.is_none());
    }

    #[test]
    fn a_failed_cleanup_is_shown_and_frees_the_toggle() {
        let mut app = App::new();
        let _ = app.update(Message::Cleaned(Err("no".into())));
        assert!(!app.busy && app.error.as_deref() == Some("no") && app.session.is_none());
    }

    #[test]
    fn quit_when_idle_exits_at_once() {
        let mut app = settled(false);
        assert_eq!(app.update(Message::Quit).units(), 1);
        assert!(app.quitting && !app.busy);
    }

    #[test]
    fn quit_with_tunnel_disconnects_and_ignores_a_second_quit() {
        let mut app = settled(true);
        assert!(app.update(Message::Quit).units() > 0, "disconnect, then exit");
        assert!(app.quitting && app.busy && app.session.is_none());
        assert_eq!(app.update(Message::Quit).units(), 0, "second Quit must not exit mid-disconnect");
        assert!(app.busy);
    }

    #[test]
    fn quit_while_connecting_waits_then_disconnects_or_exits() {
        let mut app = settled(false);
        app.profile = Some(profile(true));
        give_exits(&mut app, vec![exit("no-osl-1", "203.0.113.5")]);
        let _ = app.update(Message::ToggleConnection);
        assert!(app.busy);
        assert_eq!(app.update(Message::Quit).units(), 0);
        assert_eq!(app.update(Message::Quit).units(), 0);
        assert!(app.update(Message::Connected(Ok(session()))).units() > 0, "disconnect, then exit");
        assert!(app.session.is_none() && app.busy, "the new tunnel is being taken down");

        let mut app = settled(false);
        app.profile = Some(profile(true));
        give_exits(&mut app, vec![exit("no-osl-1", "203.0.113.5")]);
        let _ = app.update(Message::ToggleConnection);
        let _ = app.update(Message::Quit);
        assert_eq!(app.update(Message::Connected(Err("no".into()))).units(), 1, "just exit");
    }

    #[test]
    fn quit_during_user_disconnect_waits_for_it() {
        let mut app = settled(true);
        let _ = app.update(Message::ToggleConnection);
        assert!(app.busy && app.session.is_some());
        assert_eq!(app.update(Message::Quit).units(), 0, "no second disconnect");
        assert!(app.session.is_some());
        assert_eq!(app.update(Message::Disconnected(Ok(()))).units(), 1, "exit");
        assert!(app.session.is_none());
    }

    #[test]
    fn quit_during_cleanup_exits_after_it() {
        let mut app = App::new();
        assert_eq!(app.update(Message::Quit).units(), 0);
        assert_eq!(app.update(Message::Cleaned(Ok(()))).units(), 1);
    }

    #[test]
    fn connect_is_refused_without_an_account_or_time() {
        let now = 1_000;
        let mut app = settled(false);
        assert!(app.connect_refusal(now).unwrap().contains("No account"));
        app.profile = Some(profile(false));
        assert!(app.connect_refusal(now).unwrap().contains("No account"));
        app.profile = Some(profile(true));
        give_exits(&mut app, vec![exit("no-osl-1", "203.0.113.5")]);
        assert_eq!(app.connect_refusal(now), None, "status not known yet: the service decides");
        app.paid_until = Some(now);
        assert!(app.connect_refusal(now).unwrap().contains("No time left"));
        app.paid_until = Some(0);
        assert!(app.connect_refusal(now).is_some());
        app.paid_until = Some(now + 1);
        assert_eq!(app.connect_refusal(now), None);
    }

    #[test]
    fn a_refused_connect_starts_nothing() {
        let mut app = settled(false);
        assert_eq!(app.update(Message::ToggleConnection).units(), 0);
        assert!(!app.busy && app.error.as_deref().is_some_and(|e| e.contains("No account")));

        let mut app = settled(false);
        app.profile = Some(profile(true));
        app.paid_until = Some(1);
        assert_eq!(app.update(Message::ToggleConnection).units(), 0);
        assert!(!app.busy && app.error.is_none(), "expiry is shown on the plate, not as an error");
    }

    #[test]
    fn a_paid_account_connects() {
        let mut app = settled(false);
        app.profile = Some(profile(true));
        give_exits(&mut app, vec![exit("no-osl-1", "203.0.113.5")]);
        app.paid_until = Some(u64::MAX);
        assert!(app.update(Message::ToggleConnection).units() > 0);
        assert!(app.busy);
    }

    #[test]
    fn entering_a_bad_number_fails_locally() {
        let mut app = settled(false);
        app.profile = Some(profile(false));
        assert_eq!(app.update(Message::EnterAccount("1234 5678".into())).units(), 0);
        assert!(!app.busy && app.account_error.is_some());
    }

    #[test]
    fn a_new_account_is_saved_before_the_app_is_idle() {
        let mut app = settled(false);
        app.profile = Some(profile(false));
        assert!(app.update(Message::CreateAccount).units() > 0);
        assert!(app.busy);
        assert_eq!(app.update(Message::CreateAccount).units(), 0, "no second create while busy");
        assert!(app.update(Message::Created(Ok(Number::parse(NUMBER).unwrap()))).units() > 0, "writes account.json");
        assert!(app.busy && app.account().is_some() && app.paid_until == Some(0));
        assert_eq!(app.update(Message::AccountSaved(Ok(()))).units(), 0);
        assert!(!app.busy && app.account_error.is_none());
    }

    #[test]
    fn a_wrong_number_is_not_kept() {
        let mut app = settled(false);
        app.profile = Some(profile(false));
        assert!(app.update(Message::EnterAccount("1234-5678-9012-3456-7890".into())).units() > 0);
        assert!(app.busy);
        let _ = app.update(Message::Entered(Err("unauthorised".into())));
        assert!(!app.busy && app.account().is_none() && app.account_error.is_some());
    }

    /// Settled, with an account on file and no tunnel.
    fn with_account() -> App {
        let mut app = settled(false);
        app.profile = Some(profile(true));
        app
    }

    const OTHER: &str = "09876543210987654321";

    #[test]
    fn first_run_means_a_profile_without_a_number() {
        let mut app = settled(false);
        assert!(!app.first_run(), "still loading");
        app.profile = Some(profile(false));
        assert!(app.first_run());
        app.profile = Some(profile(true));
        assert!(!app.first_run());
        // The profile arriving with no number puts the cursor in the field.
        let mut app = settled(false);
        assert!(app.update(Message::ProfileLoaded(Ok(profile(false)))).units() > 0);
        assert!(app.first_run());
    }

    #[test]
    fn typing_keeps_only_digits_and_clears_the_error() {
        let mut app = settled(false);
        app.account_error = Some("old".into());
        assert!(app.update(Message::AccountInput("1234 5678\n".into())).units() > 0, "caret to the end");
        assert_eq!(app.account_input, "12345678");
        assert!(app.account_error.is_none());
        let _ = app.update(Message::AccountInput("1234-5678-9012-3456-7890-12".into()));
        assert_eq!(app.account_input, NUMBER);
    }

    #[test]
    fn no_account_then_create_then_shown_then_home() {
        let mut app = settled(false);
        let _ = app.update(Message::ProfileLoaded(Ok(profile(false))));
        assert!(app.first_run() && !app.fresh);
        let _ = app.update(Message::CreateAccount);
        let _ = app.update(Message::Created(Ok(Number::parse(NUMBER).unwrap())));
        assert!(app.fresh && !app.first_run(), "the new number is shown, large");
        let _ = app.update(Message::AccountSaved(Ok(())));
        assert!(app.fresh && !app.busy, "saving does not dismiss it");
        let _ = app.update(Message::Written);
        assert!(!app.fresh && app.account().is_some(), "home");
    }

    #[test]
    fn enter_a_number_then_validate_then_home() {
        let mut app = settled(false);
        app.profile = Some(profile(false));
        let _ = app.update(Message::AccountInput("1234 5678 9012 3456 7890".into()));
        assert!(app.update(Message::EnterAccount(app.account_input.clone())).units() > 0);
        assert!(app.busy && app.account().is_none(), "kept only once the service knows it");
        let n = Number::parse(NUMBER).unwrap();
        let _ = app.update(Message::Entered(Ok((n, 99))));
        assert!(app.account().is_some() && !app.first_run() && !app.fresh, "straight to home");
        assert!(app.account_input.is_empty() && app.paid_until == Some(99));
        let _ = app.update(Message::AccountSaved(Ok(())));
        assert!(!app.busy);
    }

    #[test]
    fn a_wrong_number_leaves_the_field_as_it_was() {
        let mut app = settled(false);
        app.profile = Some(profile(false));
        let _ = app.update(Message::AccountInput(NUMBER.into()));
        let _ = app.update(Message::EnterAccount(NUMBER.into()));
        let _ = app.update(Message::Entered(Err("That number isn't an account.".into())));
        assert_eq!(app.account_error.as_deref(), Some("That number isn't an account."));
        assert!(!app.busy && app.account().is_none());
        assert_eq!(app.account_input, NUMBER, "fix a digit rather than type it all again");
    }

    #[test]
    fn switching_keeps_the_old_number_until_the_new_one_is_accepted() {
        let mut app = with_account();
        let old = app.account().cloned();
        let _ = app.update(Message::AskSwitch);
        assert_eq!(app.switch, Switch::Confirm);
        // Entering is not possible before the confirm step.
        assert_eq!(app.update(Message::EnterAccount(OTHER.into())).units(), 0);
        let _ = app.update(Message::CancelSwitch);
        assert_eq!(app.switch, Switch::Off);
        assert_eq!(app.update(Message::ConfirmSwitch).units(), 0, "nothing to confirm");

        let _ = app.update(Message::AskSwitch);
        assert!(app.update(Message::ConfirmSwitch).units() > 0, "focus the field");
        assert_eq!(app.switch, Switch::Entering);
        assert!(app.update(Message::EnterAccount(OTHER.into())).units() > 0);
        assert_eq!(app.account().cloned(), old, "still the old one while checking");
        assert_eq!(app.update(Message::CancelSwitch).units(), 0);
        assert_eq!(app.switch, Switch::Entering, "no cancel mid-check");
        let _ = app.update(Message::Entered(Err("That number isn't an account.".into())));
        assert_eq!((app.account().cloned(), app.switch), (old, Switch::Entering), "failed: old one kept");
        assert!(!app.busy);

        let _ = app.update(Message::EnterAccount(OTHER.into()));
        let _ = app.update(Message::Entered(Ok((Number::parse(OTHER).unwrap(), 5))));
        assert_eq!(app.account(), Number::parse(OTHER).as_ref());
        assert_eq!(app.switch, Switch::Off);
        assert!(!app.copied && !app.fresh);
    }

    #[test]
    fn a_tunnel_blocks_switching_accounts() {
        let mut app = with_account();
        app.session = Some(session());
        let _ = app.update(Message::AskSwitch);
        assert_eq!(app.switch, Switch::Off);
        assert!(app.account_error.is_some());
        let mut app = settled(false);
        app.profile = Some(profile(false));
        let _ = app.update(Message::AskSwitch);
        assert_eq!(app.switch, Switch::Off, "no number, nothing to replace");
    }

    #[test]
    fn a_number_cannot_be_replaced_without_asking() {
        let mut app = with_account();
        assert_eq!(app.update(Message::EnterAccount(OTHER.into())).units(), 0);
        assert!(!app.busy);
    }

    #[test]
    fn copy_needs_a_number_and_is_forgotten_when_it_changes() {
        let mut app = settled(false);
        app.profile = Some(profile(false));
        assert_eq!(app.update(Message::Copy).units(), 0);
        assert!(!app.copied);
        let mut app = with_account();
        assert!(app.update(Message::Copy).units() > 0);
        assert!(app.copied);
        let _ = app.update(Message::AskSwitch);
        let _ = app.update(Message::ConfirmSwitch);
        let _ = app.update(Message::EnterAccount(OTHER.into()));
        let _ = app.update(Message::Entered(Ok((Number::parse(OTHER).unwrap(), 1))));
        assert!(!app.copied);
    }

    #[test]
    fn tab_moves_focus_either_way() {
        let mut app = settled(false);
        assert!(app.update(Message::FocusMove { back: false }).units() > 0);
        assert!(app.update(Message::FocusMove { back: true }).units() > 0);
    }

    #[test]
    fn quit_during_account_work_waits_for_it() {
        let mut app = settled(false);
        app.profile = Some(profile(false));
        let _ = app.update(Message::CreateAccount);
        assert_eq!(app.update(Message::Quit).units(), 0);
        assert!(app.update(Message::Created(Ok(Number::parse(NUMBER).unwrap()))).units() > 0);
        assert!(app.busy, "still saving");
        assert_eq!(app.update(Message::AccountSaved(Ok(()))).units(), 1, "now exit");
    }

    #[test]
    fn redeem_updates_the_time_and_clears_the_field() {
        let mut app = settled(false);
        app.profile = Some(profile(true));
        assert_eq!(app.update(Message::RedeemVoucher("  ".into())).units(), 0);
        app.voucher_input = "ABCD".into();
        assert!(app.update(Message::RedeemVoucher("ABCD".into())).units() > 0);
        assert!(app.busy);
        let _ = app.update(Message::Redeemed(Ok(77)));
        assert!(!app.busy && app.paid_until == Some(77) && app.voucher_input.is_empty());
    }

    #[test]
    fn due_ticket_is_refreshed_and_the_result_stored() {
        let now = account::now();
        let mut app = connected(now + 86_400 * 30, now + 60);
        assert!(app.update(Message::RefreshCheck).units() > 0);
        assert!(app.busy);
        assert_eq!(app.update(Message::ToggleConnection).units(), 0, "no disconnect across a renewal");
        assert_eq!(app.update(Message::RefreshCheck).units(), 0, "one at a time");
        let _ = app.update(Message::TicketRefreshed(Ok(Ticket::new("new", now + 86_400))));
        assert!(!app.busy && app.refresh_warning.is_none());
        assert_eq!(app.session.as_ref().unwrap().ticket.expires, now + 86_400);
        assert_eq!(app.update(Message::RefreshCheck).units(), 0, "not due any more");
    }

    #[test]
    fn a_failed_refresh_warns_and_keeps_the_tunnel() {
        let now = account::now();
        let mut app = connected(now + 86_400 * 30, now + 60);
        let _ = app.update(Message::RefreshCheck);
        let _ = app.update(Message::TicketRefreshed(Err("offline".into())));
        assert!(app.session.is_some() && app.connected_at.is_some() && !app.busy);
        assert_eq!(app.refresh_warning.as_deref(), Some("offline"));
        assert!(app.update(Message::RefreshCheck).units() > 0, "retried");
    }

    #[test]
    fn quit_during_a_refresh_waits_then_disconnects() {
        let now = account::now();
        let mut app = connected(now + 86_400 * 30, now + 60);
        let _ = app.update(Message::RefreshCheck);
        assert_eq!(app.update(Message::Quit).units(), 0);
        assert!(app.update(Message::TicketRefreshed(Err("x".into()))).units() > 0, "disconnect, then exit");
        assert!(app.session.is_none() && app.busy);
    }

    #[test]
    fn no_refresh_without_a_tunnel_or_when_quitting() {
        let mut app = settled(false);
        app.profile = Some(profile(true));
        assert_eq!(app.update(Message::RefreshCheck).units(), 0);
        let now = account::now();
        let mut app = connected(now + 86_400 * 30, now + 60);
        let _ = app.update(Message::Quit);
        assert_eq!(app.update(Message::RefreshCheck).units(), 0);
    }

    #[test]
    fn connect_needs_an_exit() {
        let mut app = settled(false);
        app.profile = Some(profile(true));
        assert!(app.connect_refusal(1).unwrap().contains("No exit"));
        assert_eq!(app.update(Message::ToggleConnection).units(), 0);
        assert!(!app.busy && app.error.is_some());
        app.over = Some(Config { wg_endpoint: None, ..config("127.0.0.1") });
        assert_eq!(app.connect_refusal(1), None, "the override alone is enough");
        let app = ready();
        assert_eq!(app.connect_refusal(1), None);
    }

    #[test]
    fn selecting_an_exit_is_remembered_in_the_profile() {
        let mut app = ready();
        assert_eq!(app.target(), Some(config("203.0.113.5")), "first exit by default");
        assert!(app.update(Message::SelectExit("se-sto-1".into())).units() > 0, "writes account.json");
        assert_eq!(app.selected.as_deref(), Some("se-sto-1"));
        assert_eq!(app.profile.as_ref().unwrap().exit.as_deref(), Some("se-sto-1"));
        assert_eq!(app.target(), Some(config("203.0.113.6")));
        assert!(!app.busy, "saving the choice does not hold the toggle");
        // An id that is not in the list, or a change while connected, does nothing.
        assert_eq!(app.update(Message::SelectExit("nope".into())).units(), 0);
        assert_eq!(app.selected.as_deref(), Some("se-sto-1"));
        let mut up = ready();
        up.session = Some(session());
        assert_eq!(up.update(Message::SelectExit("se-sto-1".into())).units(), 0);
        assert_eq!(up.selected, None);
    }

    #[test]
    fn the_saved_exit_comes_back_with_the_profile() {
        let mut app = ready();
        let mut p = profile(true);
        p.exit = Some("se-sto-1".into());
        let _ = app.update(Message::ProfileLoaded(Ok(p)));
        assert_eq!(app.exit().unwrap().id, "se-sto-1");
    }

    #[cfg(debug_assertions)]
    #[test]
    fn config_json_wins_over_the_selection() {
        let mut app = ready();
        let _ = app.update(Message::SelectExit("se-sto-1".into()));
        let _ = app.update(Message::OverrideLoaded(Ok(Some(config("127.0.0.1")))));
        assert_eq!(app.target(), Some(config("127.0.0.1")));
        let _ = app.update(Message::OverrideLoaded(Ok(None)));
        assert_eq!(app.target(), Some(config("203.0.113.6")));
    }

    #[test]
    fn a_fresh_list_replaces_the_cache_and_a_failed_fetch_keeps_it() {
        let mut app = App::new();
        let _ = app.update(Message::ExitsLoaded(Some(loaded(vec![exit("a-1", "203.0.113.5")]))));
        let _ = app.update(Message::ExitsFetched(Err("offline".into())));
        assert_eq!(app.exits.len(), 1);
        assert_eq!(app.exits_error, None, "a cached list is good enough");
        let fresh = loaded(vec![exit("b-1", "203.0.113.6"), exit("b-2", "203.0.113.7")]);
        let _ = app.update(Message::ExitsFetched(Ok(fresh)));
        assert_eq!(app.exits.len(), 2);
        // A late cache read does not replace the fresh list.
        let _ = app.update(Message::ExitsLoaded(Some(loaded(vec![exit("a-1", "203.0.113.5")]))));
        assert_eq!(app.exits[0].id, "b-1");
        let mut app = App::new();
        let _ = app.update(Message::ExitsFetched(Err("offline".into())));
        assert_eq!(app.exits_error.as_deref(), Some("offline"));
    }

    #[test]
    fn a_saved_exit_that_is_gone_refuses_connect() {
        let mut app = ready();
        app.selected = Some("gone-1".into());
        assert_eq!(app.exit(), None);
        let why = app.connect_refusal(1).unwrap();
        assert_eq!(why, "Your exit gone-1 is no longer offered, pick another.");
        assert_eq!(app.update(Message::ToggleConnection).units(), 0, "nothing is started");
        assert!(!app.busy && app.error.as_deref() == Some(why.as_str()));
        // Picking another clears it.
        let _ = app.update(Message::SelectExit("se-sto-1".into()));
        assert_eq!(app.connect_refusal(1), None);
        // Nothing saved: the first exit, silently.
        app.selected = None;
        assert_eq!(app.connect_refusal(1), None);
        assert_eq!(app.target(), Some(config("203.0.113.5")));
        // What is shown is plain text of a sensible length.
        app.selected = Some(format!("a\u{202E}b\n{}", "x".repeat(100)));
        assert!(!app.no_exit().contains(['\u{202E}', '\n']) && app.no_exit().len() < 100);
    }

    #[test]
    fn a_list_error_is_the_refusal_when_there_is_no_exit() {
        let mut app = settled(false);
        app.profile = Some(profile(true));
        let _ = app.update(Message::ExitsFetched(Err("Your clock is off by about 72 hours.".into())));
        assert_eq!(app.connect_refusal(1).as_deref(), Some("Your clock is off by about 72 hours."));
        let _ = app.update(Message::ToggleConnection);
        assert!(app.error.as_deref().is_some_and(|e| e.contains("clock is off")));
        let _ = app.update(Message::ExitsFetched(Ok(loaded(vec![exit("no-osl-1", "203.0.113.5")]))));
        assert_eq!(app.connect_refusal(1), None, "a good list clears it");
    }

    #[test]
    fn the_list_ages_out_and_is_fetched_again_on_the_tick() {
        let now = account::now();
        let mut app = ready();
        app.exits_issued = now - MAX_AGE;
        app.age_out(now);
        assert_eq!(app.exits.len(), 2, "exactly a week is still good");
        app.exits_issued = now - MAX_AGE - 1;
        app.age_out(now);
        assert!(app.exits.is_empty() && app.exits_error.as_deref().is_some_and(|e| e.contains("out of date")));
        assert!(app.connect_refusal(now).unwrap().contains("out of date"));
        // The tick ages the list and asks again (there is a service to ask).
        let mut app = ready();
        app.exits_issued = 1;
        assert!(app.update(Message::ExitsRefresh).units() > 0);
        assert!(app.exits.is_empty());
        let mut app = App::new();
        assert_eq!(app.update(Message::ExitsRefresh).units(), 0, "no profile, nobody to ask");
        assert_eq!(exits::REFETCH_EVERY, Duration::from_secs(6 * 3600));
    }

    #[test]
    fn a_release_build_ignores_an_override_that_gets_through() {
        let mut app = ready();
        let over = Some(config("127.0.0.1"));
        // What `OverrideLoaded` stores in a release build.
        app.over = tunnel::effective_override(false, over);
        assert_eq!(app.over, None);
        assert_eq!(app.target(), Some(config("203.0.113.5")));
    }
}
