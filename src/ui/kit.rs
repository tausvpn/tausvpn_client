//! The Taus "Instrument" design system: tokens and components. Knows nothing about `App`.
//! Values mirror `tokens.json` (Night theme); component names mirror `bundle.css`.

use iced::font::Weight;
use iced::mouse::Cursor;
use iced::widget::canvas::{self, Frame, Geometry, Path, Stroke};
use iced::widget::text::{IntoFragment, LineHeight};
use iced::widget::{Column, Id, Text, button, canvas as draw, column, container, row, space, stack, svg, text, text_input};
use iced::{Alignment, Border, Color, Element, Font, Length, Padding, Point, Rectangle, Renderer, Size, Theme};

// ------------------------------------------------------------------ Colour

pub const VOID: Color = Color::from_rgb8(0x0b, 0x0a, 0x09);
pub const GROUND: Color = Color::from_rgb8(0x13, 0x11, 0x10);
pub const RAISED: Color = Color::from_rgb8(0x1c, 0x19, 0x17);
pub const SUNKEN: Color = Color::from_rgb8(0x07, 0x07, 0x06);
pub const HAIRLINE: Color = Color::from_rgb8(0x2a, 0x25, 0x21);
pub const EDGE: Color = Color::from_rgb8(0x6b, 0x61, 0x53);
pub const INK: Color = Color::from_rgb8(0xf4, 0xec, 0xdd);
pub const INK_2: Color = Color::from_rgb8(0xad, 0xa0, 0x8b);
pub const AMBER: Color = Color::from_rgb8(0xf2, 0xa0, 0x3c);
pub const AMBER_DEEP: Color = Color::from_rgb8(0xc9, 0x7c, 0x1e);
pub const AMBER_WASH: Color = Color::from_rgb8(0x2a, 0x1c, 0x0b);
pub const ON_AMBER: Color = Color::from_rgb8(0x14, 0x0e, 0x05);
pub const ICE: Color = Color::from_rgb8(0x8f, 0xc9, 0xd8);
pub const IDLE: Color = Color::from_rgb8(0x5c, 0x6a, 0x70);
pub const ALERT: Color = Color::from_rgb8(0xff, 0x5a, 0x3c);
pub const ALERT_WASH: Color = Color::from_rgb8(0x2d, 0x0f, 0x08);
pub const MARK: Color = INK;

pub fn theme() -> Theme {
    Theme::custom(
        "Taus Night",
        iced::theme::Palette {
            background: VOID,
            text: INK,
            primary: ICE,
            success: AMBER,
            warning: ALERT,
            danger: ALERT,
        },
    )
}

// ------------------------------------------------------------------- Type

pub const FONTS: [&[u8]; 5] = [
    include_bytes!("../../assets/fonts/InstrumentSans-Regular.ttf"),
    include_bytes!("../../assets/fonts/InstrumentSans-SemiBold.ttf"),
    include_bytes!("../../assets/fonts/JetBrainsMono-Regular.ttf"),
    include_bytes!("../../assets/fonts/JetBrainsMono-SemiBold.ttf"),
    include_bytes!("../../assets/fonts/MartianMono-SemiBold.ttf"),
];

pub const SANS: Font = Font::with_name("Instrument Sans");
const SANS_SEMI: Font = Font { weight: Weight::Semibold, ..SANS };
const MONO: Font = Font::with_name("JetBrains Mono");
const MONO_SEMI: Font = Font { weight: Weight::Semibold, ..MONO };
const DISPLAY: Font = Font { weight: Weight::Semibold, ..Font::with_name("Martian Mono") };

fn styled<'a>(s: impl IntoFragment<'a>, font: Font, size: f32, line: f32) -> Text<'a> {
    text(s).font(font).size(size).line_height(LineHeight::Absolute(line.into()))
}

/// If it's a value, it's mono. If it's a sentence, it's sans.
/// If it's a control label, it's mono uppercase. If it's the wordmark, it's display.
pub fn wordmark<'a>() -> Text<'a> {
    styled("taus", DISPLAY, 24.0, 32.0).color(MARK)
}
pub fn heading_m<'a>(s: impl IntoFragment<'a>) -> Text<'a> {
    styled(s, SANS_SEMI, 20.0, 28.0)
}
pub fn body<'a>(s: impl IntoFragment<'a>) -> Text<'a> {
    styled(s, SANS, 15.0, 24.0)
}
pub fn body_s<'a>(s: impl IntoFragment<'a>) -> Text<'a> {
    styled(s, SANS, 13.0, 20.0).color(INK_2)
}
pub fn readout_xl<'a>(s: impl IntoFragment<'a>) -> Text<'a> {
    styled(s, MONO, 44.0, 48.0)
}
pub fn readout_l<'a>(s: impl IntoFragment<'a>) -> Text<'a> {
    styled(s, MONO, 28.0, 32.0)
}
pub fn readout_m<'a>(s: impl IntoFragment<'a>) -> Text<'a> {
    styled(s, MONO, 22.0, 28.0)
}
pub fn readout_s<'a>(s: impl IntoFragment<'a>) -> Text<'a> {
    styled(s, MONO, 13.0, 20.0)
}
pub fn label<'a>(s: &str) -> Text<'a> {
    styled(s.to_uppercase(), MONO_SEMI, 12.0, 16.0)
}
pub fn label_s<'a>(s: &str) -> Text<'a> {
    styled(s.to_uppercase(), MONO_SEMI, 11.0, 16.0)
}

// ------------------------------------------------------------------ Icons

pub const LEDGER: &[u8] = include_bytes!("../../assets/icons/ledger.svg");
pub const PORT: &[u8] = include_bytes!("../../assets/icons/port.svg");

const MARK_STEM: &[u8] = include_bytes!("../../assets/icons/mark.svg");
const MARK_FOOT: &[u8] = include_bytes!("../../assets/icons/mark-foot.svg");

/// The taus mark, as in the app icon: the foot turns amber while connected.
pub fn mark<'a, M: 'a>(connected: bool) -> Element<'a, M> {
    let layer = |bytes: &'static [u8], color: Color| {
        svg(svg::Handle::from_memory(bytes))
            .width(24)
            .height(24)
            .style(move |_, _| svg::Style { color: Some(color) })
    };
    stack![layer(MARK_STEM, MARK), layer(MARK_FOOT, if connected { AMBER } else { MARK })].into()
}

pub fn icon_button<'a, M: Clone + 'a>(icon: &'static [u8], on_press: M) -> Element<'a, M> {
    let glyph = svg(svg::Handle::from_memory(icon))
        .width(24)
        .height(24)
        .style(|_, status| svg::Style {
            color: Some(if status == svg::Status::Hovered { INK } else { INK_2 }),
        });
    // 24px icon + 10px padding = the 44px target-min.
    button(glyph).padding(10).style(bare).on_press(on_press).into()
}

// ---------------------------------------------------------------- Chamfer

/// Top-right and bottom-left corners cut: "you can act on this".
struct Chamfer {
    cut: f32,
    face: Color,
    edge: Color,
    hover: Option<(Color, Color)>,
    ticks: bool,
}

impl<M> canvas::Program<M> for Chamfer {
    type State = ();

    fn draw(&self, _: &(), renderer: &Renderer, _: &Theme, bounds: Rectangle, cursor: Cursor) -> Vec<Geometry> {
        let (face, edge) = match self.hover {
            Some(hover) if cursor.is_over(bounds) => hover,
            _ => (self.face, self.edge),
        };
        let size = bounds.size();
        let mut frame = Frame::new(renderer, size);
        frame.fill(&chamfer(Point::ORIGIN, size, self.cut), edge);
        let inner = Size::new(size.width - 2.0, size.height - 2.0);
        frame.fill(&chamfer(Point::new(1.0, 1.0), inner, self.cut), face);

        if self.ticks {
            // 8px amber registration marks, top-left and bottom-right, 10px in.
            let (w, h) = (size.width, size.height);
            let marks = Path::new(|p| {
                p.move_to(Point::new(10.0, 18.0));
                p.line_to(Point::new(10.0, 10.0));
                p.line_to(Point::new(18.0, 10.0));
                p.move_to(Point::new(w - 18.0, h - 10.0));
                p.line_to(Point::new(w - 10.0, h - 10.0));
                p.line_to(Point::new(w - 10.0, h - 18.0));
            });
            frame.stroke(&marks, Stroke::default().with_color(AMBER).with_width(1.0));
        }

        let geometry: Geometry = frame.into_geometry();
        vec![geometry]
    }
}

fn chamfer(o: Point, s: Size, c: f32) -> Path {
    Path::new(|p| {
        p.move_to(o);
        p.line_to(Point::new(o.x + s.width - c, o.y));
        p.line_to(Point::new(o.x + s.width, o.y + c));
        p.line_to(Point::new(o.x + s.width, o.y + s.height));
        p.line_to(Point::new(o.x + c, o.y + s.height));
        p.line_to(Point::new(o.x, o.y + s.height - c));
        p.close();
    })
}

fn chamfered<'a, M: 'a>(content: impl Into<Element<'a, M>>, shape: Chamfer) -> Element<'a, M> {
    stack![content.into()]
        .push_under(draw(shape).width(Length::Fill).height(Length::Fill))
        .into()
}

// ----------------------------------------------------------------- Button

#[allow(dead_code)]
pub enum Kind {
    Primary,
    Secondary,
    Danger,
}

/// Chamfered `--md` button. Full width: every page in this window is a sheet.
pub fn action<'a, M: Clone + 'a>(label_text: &str, kind: Kind, on_press: M) -> Element<'a, M> {
    let (face, edge, ink, hover) = match kind {
        Kind::Primary => (AMBER, AMBER, ON_AMBER, (AMBER_DEEP, AMBER_DEEP)),
        Kind::Secondary => (GROUND, EDGE, INK, (RAISED, INK_2)),
        Kind::Danger => (GROUND, ALERT, ALERT, (ALERT_WASH, ALERT)),
    };
    let face_content = container(label(label_text).color(ink)).center_x(Length::Fill).center_y(40);
    let shape = Chamfer { cut: 9.0, face, edge, hover: Some(hover), ticks: false };
    button(chamfered(face_content, shape))
        .padding(0)
        .style(bare)
        .on_press(on_press)
        .into()
}

/// Tertiary action: `ice`, no face.
pub fn ghost<'a, M: Clone + 'a>(label_text: &str, on_press: M) -> Element<'a, M> {
    button(label(label_text))
        .padding([14, 0])
        .style(|_, status| button::Style {
            text_color: if status == button::Status::Hovered { INK } else { ICE },
            ..button::Style::default()
        })
        .on_press(on_press)
        .into()
}

fn bare(_: &Theme, _: button::Status) -> button::Style {
    button::Style::default()
}

// ----------------------------------------------------------------- Toggle

/// The connection pill — the one pill in the product.
pub fn toggle<'a, M: Clone + 'a>(on: bool, on_press: M) -> Element<'a, M> {
    let knob = container(space())
        .width(40)
        .height(40)
        .style(move |_| container::Style {
            background: Some((if on { AMBER } else { IDLE }).into()),
            border: Border::default().rounded(999),
            ..container::Style::default()
        });
    let (word, pad) = if on {
        ("Disconnect", Padding::ZERO.left(16))
    } else {
        ("Connect", Padding::ZERO.right(16))
    };
    let word = container(label(word).color(INK)).padding(pad);
    let content = if on { row![word, knob] } else { row![knob, word] };

    let pill = container(content.spacing(16).align_y(Alignment::Center))
        .center_y(56)
        .padding([0, 12])
        .style(move |_| container::Style {
            background: Some(GROUND.into()),
            border: Border::default().rounded(999).width(1).color(if on { AMBER } else { EDGE }),
            ..container::Style::default()
        });
    button(pill).padding(0).style(bare).on_press(on_press).into()
}

// ------------------------------------------------------------ StatusPlate

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum State {
    Idle,
    Live,
    Fault,
}

/// State glyph: shape carries the meaning, colour only confirms it.
struct Glyph(State);

impl<M> canvas::Program<M> for Glyph {
    type State = ();

    fn draw(&self, _: &(), renderer: &Renderer, _: &Theme, bounds: Rectangle, _: Cursor) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let c = frame.center();

        let geometry = match self.0 {
            State::Live => {
                frame.fill(&Path::circle(c, 4.5), AMBER);
                frame.into_geometry()
            }
            State::Idle => {
                frame.stroke(
                    &Path::circle(c, 3.75),
                    Stroke::default().with_color(IDLE).with_width(1.5),
                );
                frame.into_geometry()
            }
            State::Fault => {
                frame.fill(
                    &Path::new(|p| {
                        p.move_to(Point::new(4.5, 0.0));
                        p.line_to(Point::new(9.0, 9.0));
                        p.line_to(Point::new(0.0, 9.0));
                        p.close();
                    }),
                    ALERT,
                );
                frame.into_geometry()
            }
        };

        vec![geometry]
    }
}

pub fn plate<'a, M: 'a>(state: State, value: Text<'a>, sub: Text<'a>) -> Element<'a, M> {
    let (ground, word) = match state {
        State::Idle => (SUNKEN, "Not connected"),
        State::Live => (AMBER_WASH, "Connected"),
        State::Fault => (ALERT_WASH, "Fault"),
    };
    let head = row![draw(Glyph(state)).width(9).height(9), label_s(word).color(INK_2)]
        .spacing(8)
        .align_y(Alignment::Center);

    let content = container(column![head, space().height(16), value, space().height(8), sub])
        .width(Length::Fill)
        .padding(Padding { top: 32.0, right: 32.0, bottom: 24.0, left: 32.0 });

    let shape = Chamfer { cut: 20.0, face: ground, edge: ground, hover: None, ticks: state == State::Live };
    chamfered(content, shape)
}

// ---------------------------------------------------------- Rows and lists

/// A 44px dense row. The ground is the whole selection signal.
pub fn row_button<'a, M: Clone + 'a>(
    content: impl Into<Element<'a, M>>,
    selected: bool,
    on_press: M,
) -> Element<'a, M> {
    button(container(content).center_y(44).padding([0, 16]).width(Length::Fill))
        .padding(0)
        .width(Length::Fill)
        .style(move |_, status| button::Style {
            background: Some(
                if selected {
                    AMBER_WASH
                } else if status == button::Status::Hovered {
                    RAISED
                } else {
                    GROUND
                }
                .into(),
            ),
            text_color: INK,
            ..button::Style::default()
        })
        .on_press(on_press)
        .into()
}

/// ServerRow: code · name · stat, always in that order.
pub fn server_row<'a, M: Clone + 'a>(
    code: &'a str,
    name: &'a str,
    stat: &'a str,
    selected: bool,
    on_press: M,
) -> Element<'a, M> {
    let content = row![
        readout_s(code).color(INK_2).width(34),
        body(name),
        space::horizontal(),
        readout_s(stat).color(INK_2),
    ]
    .spacing(16)
    .align_y(Alignment::Center);
    row_button(content, selected, on_press)
}

/// Settings row: title, current value, and a way in.
pub fn nav_row<'a, M: Clone + 'a>(title: &'a str, value: Element<'a, M>, on_press: M) -> Element<'a, M> {
    let content = row![body(title), space::horizontal(), value, readout_s("›").color(INK_2)]
        .spacing(16)
        .align_y(Alignment::Center);
    row_button(content, false, on_press)
}

/// Rows separated by full-bleed hairlines, including above the first.
pub fn list<'a, M: 'a>(rows: impl IntoIterator<Item = Element<'a, M>>) -> Column<'a, M> {
    rows.into_iter()
        .fold(column![hairline()], |col, r| col.push(r).push(hairline()))
}

pub fn hairline<'a, M: 'a>() -> Element<'a, M> {
    container(space())
        .width(Length::Fill)
        .height(1)
        .style(|_| container::Style::default().background(HAIRLINE))
        .into()
}

// -------------------------------------------------------------------- Tag

pub fn tag<'a, M: 'a>(s: &str, live: bool) -> Element<'a, M> {
    let (face, ink) = if live { (AMBER_WASH, INK) } else { (RAISED, INK_2) };
    let content = container(label_s(s).color(ink)).center_y(22).padding([0, 8]);
    chamfered(content, Chamfer { cut: 6.0, face, edge: face, hover: None, ticks: false })
}

// ------------------------------------------------------------------ Field

/// Single-line input on `sunken`, mono because what goes in is a value.
pub fn field<'a, M: Clone + 'a>(
    placeholder: &'a str,
    value: &'a str,
    on_input: impl Fn(String) -> M + 'a,
    on_submit: M,
) -> Element<'a, M> {
    text_input(placeholder, value)
        .on_input(on_input)
        .on_submit(on_submit)
        .font(MONO)
        .size(14)
        .padding(12)
        .style(|_, status| text_input::Style {
            background: SUNKEN.into(),
            border: Border::default().width(1).color(if matches!(status, text_input::Status::Focused { .. }) {
                AMBER
            } else {
                EDGE
            }),
            icon: INK_2,
            placeholder: IDLE,
            value: INK,
            selection: AMBER_WASH,
        })
        .into()
}

/// The account-number field: the same sunken mono field, larger, because the whole number is
/// to be read and checked at a glance. `shown` is the grouped digits; the placeholder shows
/// the format. Alert border while `invalid`.
pub fn number_field<'a, M: Clone + 'a>(
    id: Id,
    shown: &str,
    invalid: bool,
    on_input: impl Fn(String) -> M + 'a,
    on_submit: M,
) -> Element<'a, M> {
    text_input("0000 0000 0000 0000 0000", shown)
        .id(id)
        .on_input(on_input)
        .on_submit(on_submit)
        .font(MONO)
        .size(17)
        .padding(12)
        .style(move |_, status| text_input::Style {
            background: SUNKEN.into(),
            border: Border::default().width(1).color(if invalid {
                ALERT
            } else if matches!(status, text_input::Status::Focused { .. }) {
                AMBER
            } else {
                EDGE
            }),
            icon: INK_2,
            placeholder: IDLE,
            value: INK,
            selection: AMBER_WASH,
        })
        .into()
}

/// A number to be read out and copied, on two lines so it can be large.
pub fn number<'a, M: 'a>(rows: [String; 2]) -> Element<'a, M> {
    Column::with_children(rows.map(|r| readout_l(r).into())).into()
}
