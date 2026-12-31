use iced::advanced::Widget as _;
use iced::widget::{button, container, row, text, Space};
use iced::{Alignment, Element, Length};
use upn_shared::Localizer;

use crate::theme::{nav_button_style, transparent, ACCENT_CYAN, TEXT_MUTED, TEXT_PRIMARY};
use crate::ui::glass::{id, Glass, GlassMaterial};
use crate::ui::Page;

/// The floating glass navigation bar: a capsule of clear glass with a tinted glass pill
/// that springs from tab to tab when the page changes.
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

    let brand = row![
        text("UPN").size(21).color(TEXT_PRIMARY),
        container(
            text(format!("v{}", upn_shared::display_version()))
                .size(11)
                .color(ACCENT_CYAN)
        )
        .padding([2, 8])
        .style(crate::theme::badge_style(ACCENT_CYAN)),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let mut bar = row![brand, Space::new().width(Length::Fill)]
        .spacing(6)
        .align_y(Alignment::Center);

    for (page, label) in items {
        let is_active = page == active;
        let tab =
            button(
                text(label)
                    .size(14)
                    .color(if is_active { TEXT_PRIMARY } else { TEXT_MUTED }),
            )
            .padding([9, 20])
            .style(nav_button_style(is_active))
            .on_press(on_select(page));

        if is_active {
            // The active tab carries the tinted glass pill (same id for every tab, so
            // the compositor springs the pill from the old tab to the new one).
            let pill = Glass::new(tab, id::NAV_PILL)
                .capsule()
                .material(GlassMaterial::tint(0x22D3EE, 0.38))
                .animate()
                .z(2);
            bar = bar.push(pill._boxed());
        } else {
            bar = bar.push(tab._boxed());
        }
    }

    container(
        Glass::new(
            container(bar)
                .padding([10, 14])
                .width(Length::Fill)
                .style(transparent),
            id::NAV_BAR,
        )
        .capsule()
        .material(GlassMaterial::ClearBar)
        .z(0),
    )
    .padding([16, 20])
    .width(Length::Fill)
    .style(transparent)
    ._boxed()
}
