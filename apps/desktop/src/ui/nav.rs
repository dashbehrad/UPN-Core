use iced::widget::{button, container, row, text, Space};
use iced::{Alignment, Border, Element, Length};
use upn_shared::Localizer;

use crate::theme::{
    badge_style, nav_button_style, ACCENT_CYAN, BG_CARD, BORDER_SUBTLE, TEXT_MUTED, TEXT_PRIMARY,
};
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

    let version_badge = container(
        text(format!("v{}", upn_shared::display_version()))
            .size(11)
            .color(ACCENT_CYAN),
    )
    .padding([3, 8])
    .style(badge_style(ACCENT_CYAN));

    let mut nav_row = row![
        text("UPN").size(20).color(TEXT_PRIMARY),
        version_badge,
        Space::with_width(Length::Fill),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    for (page, label) in items {
        let is_active = page == active;
        let btn =
            button(
                text(label)
                    .size(14)
                    .color(if is_active { ACCENT_CYAN } else { TEXT_MUTED }),
            )
            .padding([8, 16])
            .style(nav_button_style(is_active))
            .on_press(on_select(page));
        nav_row = nav_row.push(btn);
    }

    container(nav_row)
        .padding([14, 22])
        .width(Length::Fill)
        .style(|_| container::Style {
            background: Some(iced::Background::Color(BG_CARD)),
            border: Border {
                color: BORDER_SUBTLE,
                width: 1.0,
                radius: 0.0.into(),
            },
            ..Default::default()
        })
        .into()
}
