use iced::{
    Color,
    widget::{Svg, svg},
};

pub fn wordmark(dark: bool) -> Svg<'static> {
    let bytes: &[u8] = if dark {
        include_bytes!("../assets/openpak-dark.svg")
    } else {
        include_bytes!("../assets/openpak-light.svg")
    };
    svg(svg::Handle::from_memory(bytes.to_vec()))
        .width(154)
        .height(36)
}

pub fn window_icon() -> iced::window::Icon {
    let mut reader = png::Decoder::new(&include_bytes!("../assets/openpak-icon-512.png")[..])
        .read_info()
        .expect("OpenPak PNG");
    let mut bytes = vec![0; reader.output_buffer_size()];
    let info = reader.next_frame(&mut bytes).expect("OpenPak icon pixels");
    iced::window::icon::from_rgba(bytes, info.width, info.height).expect("RGBA icon")
}

#[derive(Clone, Copy)]
pub enum Icon {
    Home,
    Card,
    Check,
    Update,
    Repair,
    Backup,
    Folder,
    Sun,
    Moon,
    Next,
    Copy,
    Save,
    Restore,
}
impl Icon {
    pub fn draw(self, color: Color, size: u16) -> Svg<'static> {
        let path = match self {
            Self::Home => "M3 10 12 3 21 10V21H15V14H9V21H3Z",
            Self::Card => "M5 21V8L10 3H19V21Z M11 7V10 M15 7V10 M9 17H15 M12 14V20",
            Self::Check => "M12 2 21 6V12Q21 18 12 22Q3 18 3 12V6Z M8 12 11 15 16 9",
            Self::Update => {
                "M20 5V10H15 M4 19V14H9 M20 10A8.3 8.3 0 0 0 5 7 M4 14A8.3 8.3 0 0 0 19 17"
            }
            Self::Repair => {
                "M14 4A5 5 0 0 0 10 10L3 17Q1 19 3 21Q5 23 7 21L14 14A6 6 0 0 0 21 7L17 11 13 7 17 3Z"
            }
            Self::Backup => "M3 14 6 5H18L21 14V20H3Z M3 14H21 M16 17H17 M8 17H9",
            Self::Folder => "M3 7V4H10L12 7H20V11 M3 7V20H19L22 11H7L3 20",
            Self::Sun => {
                "M17 12A5 5 0 1 1 7 12A5 5 0 1 1 17 12 M12 2V4 M12 20V22 M2 12H4 M20 12H22 M5 5L6 6 M18 18L19 19 M5 19L6 18 M18 6L19 5"
            }
            Self::Moon => "M21 14A9 9 0 0 1 10 3A9 9 0 1 0 21 14Z",
            Self::Next => "M9 5 16 12 9 19",
            Self::Copy => "M9 9H21V21H9Z M5 15H3V3H15V5",
            Self::Save => "M12 3V15 M7 10L12 15 17 10 M3 15V21H21V15",
            Self::Restore => "M3 4V10H9 M3 10A9 9 0 1 1 5 18 M12 8V13L15 15",
        };
        let data = format!(
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24"><path d="{path}" fill="none" stroke="black" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/></svg>"#
        );
        svg(svg::Handle::from_memory(data.into_bytes()))
            .width(size)
            .height(size)
            .style(move |_, _| svg::Style { color: Some(color) })
    }
}
