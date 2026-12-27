use iced::widget::{button, container};
use iced::{Border, Color, Theme};
use sd_core::CheckLevel;

/// OpenPak light & dark jade palette (mirrors docs/docs/contributors/design.md).
#[derive(Debug, Clone, Copy)]
pub struct OpenPakColors {
    pub paper: Color,
    pub paper_2: Color,
    pub raised: Color,
    pub border: Color,
    pub ink: Color,
    pub ink_2: Color,
    pub muted: Color,
    pub jade: Color,
    pub tint: Color,
    pub on_jade: Color,
    pub jade_hover: Color,
    pub ok: Color,
    pub ok_bg: Color,
    pub info: Color,
    pub info_bg: Color,
    pub warn: Color,
    pub warn_bg: Color,
    pub bad: Color,
    pub bad_bg: Color,
}

pub const DARK: OpenPakColors = OpenPakColors {
    paper: iced::color!(0x0b1c29),
    paper_2: Color::from_rgb(0.082, 0.110, 0.157), // #151c28
    raised: iced::color!(0x142938),
    border: iced::color!(0x33435d),
    ink: Color::from_rgb(0.945, 0.961, 0.976),   // #f1f5f9
    ink_2: Color::from_rgb(0.796, 0.835, 0.882), // #cbd5e1
    muted: Color::from_rgb(0.545, 0.608, 0.698), // #8b9bb2
    jade: iced::color!(0x53d3c4),
    jade_hover: iced::color!(0x92ebdc),
    ok: Color::from_rgb(0.204, 0.827, 0.600), // #34d399
    ok_bg: Color::from_rgba(0.204, 0.827, 0.600, 0.14),
    info: Color::from_rgb(0.376, 0.647, 0.980), // #60a5fa
    info_bg: Color::from_rgba(0.376, 0.647, 0.980, 0.14),
    warn: Color::from_rgb(0.984, 0.749, 0.141), // #fbbf24
    warn_bg: Color::from_rgba(0.984, 0.749, 0.141, 0.15),
    bad: Color::from_rgb(0.984, 0.443, 0.522), // #fb7185
    bad_bg: Color::from_rgba(0.984, 0.443, 0.522, 0.16),
    on_jade: iced::color!(0x0b1c29),
    tint: iced::color!(0x103635),
};

pub const LIGHT: OpenPakColors = OpenPakColors {
    paper: iced::color!(0xf5f7f9),
    paper_2: Color::from_rgb(0.906, 0.925, 0.953), // #e7ecf3
    raised: Color::from_rgb(1.0, 1.0, 1.0),        // #ffffff
    border: iced::color!(0xdce3ed),
    ink: iced::color!(0x142938),
    ink_2: Color::from_rgb(0.200, 0.255, 0.333), // #334155
    muted: iced::color!(0x506374),
    jade: iced::color!(0x007d79),
    jade_hover: iced::color!(0x006e6a),
    ok: Color::from_rgb(0.051, 0.541, 0.294), // #0d8a4b
    ok_bg: Color::from_rgba(0.051, 0.541, 0.294, 0.12),
    info: Color::from_rgb(0.114, 0.306, 0.847), // #1d4ed8
    info_bg: Color::from_rgba(0.114, 0.306, 0.847, 0.10),
    warn: Color::from_rgb(0.706, 0.325, 0.035), // #b45309
    warn_bg: Color::from_rgba(0.706, 0.325, 0.035, 0.12),
    bad: Color::from_rgb(0.863, 0.149, 0.149), // #dc2626
    bad_bg: Color::from_rgba(0.863, 0.149, 0.149, 0.12),
    on_jade: iced::color!(0xffffff),
    tint: iced::color!(0xe0f5f1),
};

pub fn colors(dark: bool) -> OpenPakColors {
    if dark { DARK } else { LIGHT }
}

pub fn iced_theme(dark: bool) -> Theme {
    let c = colors(dark);
    Theme::custom(
        if dark {
            "OpenPak Dark".to_string()
        } else {
            "OpenPak Light".to_string()
        },
        iced::theme::Palette {
            background: c.paper,
            text: c.ink,
            primary: c.jade,
            success: c.ok,
            danger: c.bad,
        },
    )
}

pub fn card_style(c: OpenPakColors) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(c.raised.into()),
        text_color: Some(c.ink),
        border: Border {
            color: c.border,
            width: 1.0,
            radius: 16.0.into(),
        },
        ..Default::default()
    }
}

pub fn inset_style(c: OpenPakColors) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(c.paper_2.into()),
        text_color: Some(c.ink),
        border: Border {
            color: c.border,
            width: 1.0,
            radius: 12.0.into(),
        },
        ..Default::default()
    }
}

pub fn pill_style(c: OpenPakColors, level: CheckLevel) -> impl Fn(&Theme) -> container::Style {
    let (fg, bg) = match level {
        CheckLevel::Ok => (c.ok, c.ok_bg),
        CheckLevel::Info => (c.info, c.info_bg),
        CheckLevel::Review => (c.warn, c.warn_bg),
        CheckLevel::Fix => (c.bad, c.bad_bg),
    };
    move |_| container::Style {
        background: Some(bg.into()),
        text_color: Some(fg),
        border: Border {
            color: fg,
            width: 1.0,
            radius: 999.0.into(),
        },
        ..Default::default()
    }
}

pub fn primary_button(c: OpenPakColors) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = match status {
            button::Status::Hovered | button::Status::Pressed => c.jade_hover,
            button::Status::Disabled => c.border,
            _ => c.jade,
        };
        button::Style {
            background: Some(bg.into()),
            text_color: if status == button::Status::Disabled {
                c.muted
            } else {
                c.on_jade
            },
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: 12.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn secondary_button(
    c: OpenPakColors,
    active: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = if active {
            c.jade
        } else {
            match status {
                button::Status::Hovered | button::Status::Pressed => c.tint,
                _ => c.raised,
            }
        };
        let fg = if active { c.on_jade } else { c.ink };
        button::Style {
            background: Some(bg.into()),
            text_color: fg,
            border: Border {
                color: if active { c.jade } else { c.border },
                width: 1.0,
                radius: 12.0.into(),
            },
            ..Default::default()
        }
    }
}

pub const BOLD: iced::Font = iced::Font {
    weight: iced::font::Weight::Bold,
    ..iced::Font::with_name("Rounded Mplus 1c Bold")
};
pub const TITLE: iced::Font = iced::Font {
    weight: iced::font::Weight::ExtraBold,
    ..iced::Font::with_name("Rounded Mplus 1c ExtraBold")
};

pub fn picker(
    c: OpenPakColors,
) -> impl Fn(&Theme, iced::widget::pick_list::Status) -> iced::widget::pick_list::Style {
    move |_, status| iced::widget::pick_list::Style {
        text_color: c.ink,
        placeholder_color: c.muted,
        handle_color: c.jade,
        background: c.paper.into(),
        border: Border {
            radius: 10.into(),
            width: 1.,
            color: if matches!(status, iced::widget::pick_list::Status::Active) {
                c.border
            } else {
                c.jade
            },
        },
    }
}
