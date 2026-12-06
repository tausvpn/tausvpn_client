//! Everything on screen. Reads `App`, sends `Message` back; owns nothing but
//! which page is open. Components and tokens live in `kit`.

mod kit;

use iced::widget::{column, container, row, space};
use iced::{Alignment, Element, Length, Padding, Subscription, Task};

use crate::account::{self, Number};
use crate::{App, ENTRY, Message, Switch, speed};

pub fn run() -> iced::Result {
    kit::FONTS
        .into_iter()
        .fold(iced::application(Ui::boot, Ui::update, Ui::view), |app, font| app.font(font))
        .title("taus")
        .theme(kit::theme())
        .default_font(kit::SANS)
        .subscription(Ui::subscription)
        .window(iced::window::Settings {
            size: iced::Size::new(320.0, 580.0),
            icon: crate::icon::window(false),
            // Shown by `Ui` once the start-up answers are in, so it opens on its settled layout.
            visible: false,
            ..Default::default()
        })
        .resizable(false)
        .exit_on_close_request(false)
        .run()
}

/// The app plus the one thing only the UI cares about: where we are.
struct Ui {
    app: App,
    page: Page,
    shown: bool,
}

#[derive(Debug, Clone)]
enum Event {
    Go(Page),
    App(Message),
    Show,
    Big,
    Opened(Option<iced::window::Id>),
}

impl Ui {
    fn boot() -> (Self, Task<Event>) {
        let ui = Ui { app: App::new(), page: Page::default(), shown: false };
        // The timeout shows the window even if an answer never comes.
        let late = Task::perform(tokio::time::sleep(std::time::Duration::from_secs(3)), |()| Event::Show);
        (ui, Task::batch([App::start().map(Event::App), late]))
    }

    fn update(&mut self, event: Event) -> Task<Event> {
        match event {
            Event::Go(page) => {
                self.page = page;
                Task::none()
            }
            Event::Show => self.show(),
            Event::Opened(id) => self.opened(id),
            // A beat after the window is shown: the native window is not there to be found any sooner.
            Event::Big => {
                crate::icon::set_big(self.app.connected_at.is_some());
                Task::none()
            }
            Event::App(message) => {
                if let Message::SelectExit(_) = message {
                    self.page = Page::Main;
                }
                let was = self.app.connected_at.is_some();
                let task = self.app.update(message).map(Event::App);
                let now = self.app.connected_at.is_some();
                let task = if self.app.waiting == 0 { Task::batch([task, self.show()]) } else { task };
                if was == now {
                    return task;
                }
                // The amber foot while connected: the small (title bar) icon through iced, the large
                // one (taskbar, Alt-Tab) through `set_big`.
                let icon = crate::icon::window(now);
                let swap = iced::window::oldest()
                    .and_then(move |id| icon.clone().map_or_else(Task::none, |i| iced::window::set_icon(id, i)));
                Task::batch([task, swap, Task::done(Event::Big)])
            }
        }
    }

    /// Opens the window, once. The window may not exist yet; then ask again shortly.
    fn show(&self) -> Task<Event> {
        if self.shown {
            return Task::none();
        }
        iced::window::oldest().map(Event::Opened)
    }

    fn opened(&mut self, id: Option<iced::window::Id>) -> Task<Event> {
        let Some(id) = id else {
            return Task::perform(tokio::time::sleep(std::time::Duration::from_millis(30)), |()| Event::Show);
        };
        self.shown = true;
        iced::window::set_mode(id, iced::window::Mode::Windowed).chain(Task::perform(tokio::time::sleep(std::time::Duration::from_millis(300)), |()| Event::Big))
    }

    fn subscription(&self) -> Subscription<Event> {
        self.app.subscription().map(Event::App)
    }

    fn view(&self) -> Element<'_, Event> {
        let page = match self.page {
            Page::Main => home(&self.app),
            page => sheet(&self.app, page),
        };
        // Only a debug build has an override; it is never to be mistaken for the real thing.
        match &self.app.over {
            Some(over) => column![dev_banner(over.host()), page].into(),
            None => page,
        }
    }
}

// ------------------------------------------------------------------ Labels

// ------------------------------------------------------------------- Pages

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Page {
    #[default]
    Main,
    Exits,
    Account,
    Settings,
    AppInfo,
}

impl Page {
    fn parent(self) -> Page {
        match self {
            Page::AppInfo => Page::Settings,
            _ => Page::Main,
        }
    }

    fn title(self) -> &'static str {
        match self {
            Page::Main => "taus",
            Page::Exits => "Exit",
            Page::Account => "Account",
            Page::Settings => "Settings",
            Page::AppInfo => "App info",
        }
    }
}

/// On every page while `config.json` replaces the signed exit list.
fn dev_banner(host: &str) -> Element<'_, Event> {
    container(kit::readout_s(format!("DEBUG: config.json override, exit {host}")).color(kit::ALERT))
        .width(Length::Fill)
        .padding([4, 16])
        .style(|_| container::Style::default().background(kit::ALERT_WASH))
        .into()
}

/// Mostly empty on purpose: one plate, one toggle, one status bar.
fn home(app: &App) -> Element<'_, Event> {
    // No account yet: the first thing asked for is the number, not a connection.
    let first = app.first_run();
    let header = row![kit::mark(app.connected_at.is_some()), space().width(8), kit::wordmark(), space::horizontal()]
        .extend((!first).then(|| kit::icon_button(kit::LEDGER, Event::Go(Page::Account))))
        .push(kit::icon_button(kit::PORT, Event::Go(Page::Settings)))
        .align_y(Alignment::Center)
        .padding(Padding { top: 8.0, right: 6.0, bottom: 8.0, left: 16.0 });
    if first {
        return column![header, kit::hairline(), welcome(app)].into();
    }
    // A number nobody has written down yet. The icons above still work.
    if let Some(number) = app.account().filter(|_| app.fresh) {
        return column![header, kit::hairline(), new_account(app, number)].into();
    }
    let connected = app.connected_at.is_some();

    let (code, name, stat) = match (&app.over, app.exit()) {
        (Some(_), _) => ("DEV", "config.json override", ""),
        (None, Some(e)) => (e.country.as_str(), e.city.as_str(), e.id.as_str()),
        (None, None) if app.exit_gone().is_some() => ("—", "Pick an exit", ""),
        (None, None) if app.exits_error.is_some() => ("—", "No exits available", ""),
        (None, None) => ("—", "Loading exits", ""),
    };
    let exit_row = kit::list([kit::server_row(code, name, stat, false, Event::Go(Page::Exits))]);

    let (state, value, sub) = if let Some(session) = &app.session {
        let s = app.elapsed.as_secs();
        let sub = match &app.refresh_warning {
            Some(w) => kit::readout_s(format!("Renewal failed, retrying. {w}")).color(kit::ALERT),
            None => kit::readout_s(format!("{} · {}", session.exit_ip(), session.address)).color(kit::INK_2),
        };
        (kit::State::Live, kit::readout_xl(format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)), sub)
    } else if app.busy {
        (
            kit::State::Idle,
            kit::readout_m("Connecting").color(kit::INK_2),
            kit::body_s("Registering a fresh key with the exit."),
        )
    } else if app.expired(crate::account::now()) {
        (
            kit::State::Idle,
            kit::readout_m("No time left").color(kit::ALERT),
            kit::body_s("Add time on the Account page to connect."),
        )
    } else if let Some(error) = &app.error {
        (kit::State::Fault, kit::readout_m("No tunnel").color(kit::ALERT), kit::body_s(error.as_str()))
    } else {
        (
            kit::State::Idle,
            kit::readout_m("IP visible").color(kit::ALERT),
            kit::body_s("Not connected. Your real IP is visible to every site you open."),
        )
    };
    // Quiet advice under the plate; never in the way of the toggle.
    let note = app.other_vpn.as_deref().filter(|_| app.session.is_none() && !app.busy);

    // The plate sits at 38% of the panel's height, not centred.
    let centre = column![
        space::vertical().height(Length::FillPortion(38)),
        kit::plate(state, value, sub),
        space().height(32),
        kit::toggle(connected, Event::App(Message::ToggleConnection)),
    ]
    .extend(note.map(|n| Element::from(column![space().height(16), kit::body_s(n).color(kit::INK_2)])))
    .push(space::vertical().height(Length::FillPortion(62)))
    .align_x(Alignment::Center)
    .padding([0, 16]);

    let (ip, ip_color, port, throughput) = if let Some(session) = &app.session {
        let port = session.endpoint.rsplit_once(':').map_or("—", |(_, port)| port);
        (session.exit_ip(), kit::INK_2, port, format!("↓{} ↑{} Mb/s", speed(app.rates.0), speed(app.rates.1)))
    } else {
        ("IP visible", kit::ALERT, "—", "—".to_string())
    };
    let status_bar = container(
        row![
            kit::readout_s(ip).color(ip_color),
            kit::readout_s("WG").color(kit::INK_2),
            kit::readout_s(port).color(kit::INK_2),
            kit::readout_s(throughput).color(kit::INK_2),
        ]
        .spacing(12),
    )
    .center_y(47)
    .padding([0, 16]);

    column![header, exit_row, centre, kit::hairline(), status_bar].into()
}

/// First run: the home screen is the account screen. The field has the focus, Enter uses the number.
fn welcome(app: &App) -> Element<'_, Event> {
    column![
        space::vertical().height(Length::FillPortion(38)),
        number_entry(app, "Contacting the account service."),
        space().height(16),
        row![create_button(), use_button(app)].spacing(8),
        space::vertical().height(Length::FillPortion(62)),
    ]
    .padding([0, 16])
    .into()
}

fn create_button<'a>() -> Element<'a, Event> {
    container(kit::action("Create account", kit::Kind::Primary, Event::App(Message::CreateAccount)))
        .width(Length::FillPortion(1))
        .into()
}

fn use_button(app: &App) -> Element<'_, Event> {
    let number = app.account_input.clone();
    container(kit::action("Use this number", kit::Kind::Secondary, Event::App(Message::EnterAccount(number))))
        .width(Length::FillPortion(1))
        .into()
}

/// Label, field and one line under it: the error if there is one, else help.
fn number_entry<'a>(app: &'a App, working: &'a str) -> Element<'a, Event> {
    let shown = account::group(&app.account_input);
    let field = kit::number_field(
        ENTRY,
        &shown,
        app.account_error.is_some(),
        |s| Event::App(Message::AccountInput(s)),
        Event::App(Message::EnterAccount(app.account_input.clone())),
    );
    let line = match (&app.account_error, app.busy) {
        (Some(e), _) => kit::body_s(e.as_str()).color(kit::ALERT),
        (None, true) => kit::body_s(working),
        (None, false) => kit::body_s("Create an account, or enter the number you have."),
    };
    column![kit::label_s("Account number").color(kit::INK_2), field, line].spacing(8).into()
}

/// Copy button that says so once it has been pressed.
fn copy_button<'a>(app: &App) -> Element<'a, Event> {
    kit::action(if app.copied { "Copied" } else { "Copy" }, kit::Kind::Secondary, Event::App(Message::Copy))
}

/// A new number, shown once and large. Not a modal: the header's buttons still work.
fn new_account<'a>(app: &'a App, number: &Number) -> Element<'a, Event> {
    column![
        kit::label_s("Your new account number").color(kit::INK_2),
        kit::number(number.rows()),
        copy_button(app),
        kit::body("Write this down. It can't be recovered."),
        kit::body_s("This number is the only way into the account. Write it down."),
    ]
    .extend(app.account_error.as_deref().map(|e| kit::body_s(e).color(kit::ALERT).into()))
    .push(kit::action("I have written it down", kit::Kind::Primary, Event::App(Message::Written)))
    .spacing(16)
    .padding([24, 16])
    .into()
}

/// Every other page is a sheet over main, on `ground`.
fn sheet(app: &App, page: Page) -> Element<'_, Event> {
    let header = row![
        kit::heading_m(page.title()),
        space::horizontal(),
        kit::ghost("Back", Event::Go(page.parent())),
    ]
    .align_y(Alignment::Center)
    .padding([0, 16]);

    let content = match page {
        Page::Main => unreachable!("main is not a sheet"),
        Page::Exits => exits(app),
        Page::Account => account(app),
        Page::Settings => settings(),
        Page::AppInfo => kit::list([info_row("Version", env!("CARGO_PKG_VERSION"))]).into(),
    };

    container(column![container(header).center_y(56), kit::hairline(), content])
        .width(Length::Fill)
        .height(Length::Fill)
        .style(|_| container::Style::default().background(kit::GROUND))
        .into()
}

fn exits(app: &App) -> Element<'_, Event> {
    let selected = app.exit().map(|e| e.id.as_str());
    let list = kit::list(app.exits.iter().map(|e| {
        let on = app.over.is_none() && selected == Some(e.id.as_str());
        kit::server_row(&e.country, &e.city, &e.id, on, Event::App(Message::SelectExit(e.id.clone())))
    }));
    let note = if app.over.is_some() {
        Some("config.json is present and overrides this list.")
    } else if app.exit_gone().is_some() {
        Some("Your exit is no longer offered. Pick another.")
    } else if app.session.is_some() {
        Some("Disconnect to pick another exit.")
    } else if app.exits.is_empty() {
        Some(app.exits_error.as_deref().unwrap_or("Loading exits."))
    } else {
        None
    };
    column![list].extend(note.map(|n| kit::body_s(n).color(kit::INK_2).into())).spacing(16).into()
}

fn account(app: &App) -> Element<'_, Event> {
    let Some(number) = app.account() else {
        let content = column![
            number_entry(app, "Contacting the account service."),
            row![create_button(), use_button(app)].spacing(8),
        ];
        return content.spacing(16).padding([24, 16]).into();
    };
    let head = row![kit::label_s("Account number").color(kit::INK_2), space::horizontal(), copy_ghost(app)]
        .align_y(Alignment::Center);
    let shown = column![
        head,
        kit::number(number.rows()),
        kit::body_s("This number is the only way into the account. It can't be recovered."),
    ]
    .spacing(4);
    let lower = match app.switch {
        Switch::Off => paid(app),
        Switch::Confirm => column![
            kit::body_s("This device forgets the number above. Without it you cannot get back into that account."),
            row![
                kit::action("Continue", kit::Kind::Danger, Event::App(Message::ConfirmSwitch)),
                kit::action("Cancel", kit::Kind::Secondary, Event::App(Message::CancelSwitch)),
            ]
            .spacing(8),
        ]
        .spacing(16),
        Switch::Entering => column![
            number_entry(app, "Checking the number."),
            row![
                use_button(app),
                container(kit::action("Cancel", kit::Kind::Secondary, Event::App(Message::CancelSwitch)))
                    .width(Length::FillPortion(1)),
            ]
            .spacing(8),
        ]
        .spacing(16),
    };
    // The field shows its own error.
    let error = app.account_error.as_deref().filter(|_| app.switch != Switch::Entering);
    column![shown, lower]
        .extend(error.map(|e| kit::body_s(e).color(kit::ALERT).into()))
        .spacing(16)
        .padding([16, 16])
        .into()
}

fn copy_ghost<'a>(app: &App) -> Element<'a, Event> {
    kit::ghost(if app.copied { "Copied" } else { "Copy" }, Event::App(Message::Copy))
}

/// Time left, voucher and the way to another number.
fn paid(app: &App) -> iced::widget::Column<'_, Event> {
    let left = match app.paid_until.map(|p| account::time_left(p, account::now())) {
        Some(Some(left)) => left,
        Some(None) => "None".into(),
        None => "—".into(),
    };
    let code = app.voucher_input.clone();
    column![
        readout_field("Time left", kit::readout_m(left)),
        kit::field(
            "Voucher code",
            &app.voucher_input,
            |s| Event::App(Message::VoucherInput(s)),
            Event::App(Message::RedeemVoucher(code.clone())),
        ),
        kit::action("Redeem", kit::Kind::Secondary, Event::App(Message::RedeemVoucher(code))),
        row![
            kit::ghost("Add time", Event::App(Message::OpenSite)),
            space::horizontal(),
            kit::ghost("Use a different number", Event::App(Message::AskSwitch)),
        ],
    ]
    .spacing(16)
}

fn settings<'a>() -> Element<'a, Event> {
    column![
        kit::list([
            info_row("Protocol", "WireGuard"),
            soon_row("Obfuscation"),
            soon_row("Port forwarding"),
            kit::nav_row("App info", value(env!("CARGO_PKG_VERSION")), Event::Go(Page::AppInfo)),
        ]),
        space::vertical(),
        container(kit::action("Quit", kit::Kind::Secondary, Event::App(Message::Quit))).padding(16),
    ]
    .into()
}

// ----------------------------------------------------------------- Helpers

fn value<'a>(s: &'a str) -> Element<'a, Event> {
    kit::readout_s(s).color(kit::INK_2).into()
}

/// A setting that is not built yet: shown so nobody thinks it is on, but not selectable.
fn soon_row(title: &str) -> Element<'_, Event> {
    container(row![kit::body(title), space::horizontal(), kit::tag("Coming", false)].align_y(Alignment::Center))
        .center_y(44)
        .padding([0, 16])
        .into()
}

fn readout_field<'a>(label: &str, value: iced::widget::Text<'a>) -> Element<'a, Event> {
    column![kit::label_s(label).color(kit::INK_2), value].spacing(8).into()
}

fn info_row<'a>(title: &'a str, value: &'a str) -> Element<'a, Event> {
    container(row![kit::body(title), space::horizontal(), kit::readout_s(value).color(kit::INK_2)])
        .center_y(44)
        .padding([0, 16])
        .into()
}
