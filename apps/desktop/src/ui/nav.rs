use iced::widget::{button, container, row, text, Space};
use iced::{Alignment, Element, Length};
use upn_shared::{Localizer, TextDirection};

use crate::theme::{ACCENT_CYAN, BG_CARD, TEXT_MUTED, TEXT_PRIMARY};
use crate::ui::Page;

pub fn view<'a, Message: Clone + 'a>(
    active: Page,
    loc: Localizer,
    on_select: impl Fn(Page) -> Message + 'a,
) -> Element<'a, Message> {
    let items = [
        (Page::Home, loc.t("nav.home")),
        (Page::Configs, loc.t("nav.configs")),
        (Page::Settings, loc.t("nav.settings")),
    ];

    let mut nav_row = row![].spacing(12).align_y(Alignment::Center);
    let ordered: Vec<(Page, &str)> = match loc.dir() {
        TextDirection::Rtl => items.into_iter().rev().collect(),
        TextDirection::Ltr => items.into_iter().collect(),
    };

    if loc.dir() == TextDirection::Ltr {
        nav_row = nav_row.push(text("UPN").size(20).color(ACCENT_CYAN));
        nav_row = nav_row.push(Space::with_width(Length::Fill));
    }

    for (page, label) in ordered {
        let is_active = page == active;
        let btn = button(
            text(label)
                .size(15)
                .color(if is_active { TEXT_PRIMARY } else { TEXT_MUTED }),
        )
        .padding([8, 16])
        .on_press(on_select(page));
        nav_row = nav_row.push(btn);
    }

    if loc.dir() == TextDirection::Rtl {
        nav_row = nav_row.push(Space::with_width(Length::Fill));
        nav_row = nav_row.push(text("UPN").size(20).color(ACCENT_CYAN));
    }

    container(nav_row)
        .padding([12, 20])
        .width(Length::Fill)
        .style(|_| container::Style {
            background: Some(iced::Background::Color(BG_CARD)),
            ..Default::default()
        })
        .into()
}
