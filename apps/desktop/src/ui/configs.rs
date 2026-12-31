use iced::advanced::Widget as _;
use iced::widget::{button, column, container, row, scrollable, text, text_input};
use iced::{Element, Length};
use upn_shared::{Localizer, ProfileSummary};

use crate::theme::{
    align_for, badge_style, danger_button_style, input_style, ltr_isolate, primary_button_style,
    row_style, secondary_button_style, transparent, ACCENT_CYAN, STATUS_ERROR, TEXT_MUTED,
    TEXT_PRIMARY,
};
use crate::ui::glass::{id, Glass};

#[allow(clippy::too_many_arguments)]
pub fn view<'a, Message: Clone + 'a>(
    loc: Localizer,
    profiles: &'a [ProfileSummary],
    search_query: &'a str,
    uri_input: &'a str,
    password_input: &'a str,
    pending_delete_id: Option<&'a str>,
    feedback: Option<&'a str>,
    on_search: impl Fn(String) -> Message + 'a,
    on_uri_change: impl Fn(String) -> Message + 'a,
    on_password_change: impl Fn(String) -> Message + 'a,
    on_import: Message,
    on_select: impl Fn(String) -> Message + 'a,
    on_request_delete: impl Fn(String) -> Message + 'a,
    on_confirm_delete: impl Fn(String) -> Message + 'a,
    on_cancel_delete: Message,
) -> Element<'a, Message> {
    let align = align_for(loc.dir());

    // Import card: a glass surface, so the inputs and the button sit on the glass.
    let import_box = Glass::new(
        container(
            column![
                text(loc.t("action.import")).size(17).color(TEXT_PRIMARY),
                text_input(loc.t("configs.uri_placeholder"), uri_input)
                    .on_input(on_uri_change)
                    .style(input_style)
                    .padding(10),
                text_input(loc.t("configs.password_prompt"), password_input)
                    .secure(true)
                    .on_input(on_password_change)
                    .style(input_style)
                    .padding(10),
                button(text(loc.t("action.import")).size(14))
                    .padding([10, 20])
                    .style(primary_button_style)
                    .on_press(on_import),
            ]
            .align_x(align)
            .spacing(10),
        )
        .padding(22)
        .width(Length::Fill)
        .style(transparent),
        id::IMPORT_CARD,
    )
    .rounded(26.0)
    .z(0);

    let search_bar = text_input(loc.t("configs.search"), search_query)
        .on_input(on_search)
        .style(input_style)
        .padding(10);

    let q = search_query.to_lowercase();
    let mut list_col = column![].spacing(10);
    for p in profiles
        .iter()
        .filter(|p| q.is_empty() || p.profile_name.to_lowercase().contains(&q))
    {
        let ep = p
            .server_endpoints
            .first()
            .map(|s| ltr_isolate(s))
            .unwrap_or_default();
        let fp = ltr_isolate(&p.fingerprint_sha256);

        let mut actions = row![button(text(loc.t("action.select")).size(13))
            .padding([7, 16])
            .style(primary_button_style)
            .on_press(on_select(p.profile_id.clone())),]
        .spacing(8);

        if !p.active {
            if pending_delete_id == Some(p.profile_id.as_str()) {
                actions = actions
                    .push(
                        button(text(loc.t("action.confirm_delete")).size(13))
                            .padding([7, 14])
                            .style(danger_button_style)
                            .on_press(on_confirm_delete(p.profile_id.clone()))
                            ._boxed(),
                    )
                    .push(
                        button(text(loc.t("action.cancel")).size(13))
                            .padding([7, 14])
                            .style(secondary_button_style)
                            .on_press(on_cancel_delete.clone())
                            ._boxed(),
                    );
            } else {
                actions = actions.push(
                    button(text(loc.t("action.delete")).size(13))
                        .padding([7, 14])
                        .style(secondary_button_style)
                        .on_press(on_request_delete(p.profile_id.clone()))
                        ._boxed(),
                );
            }
        }

        let card = container(
            column![
                row![
                    text(&p.profile_name).size(16).color(TEXT_PRIMARY),
                    if p.active {
                        container(
                            text(loc.t("configs.active_badge"))
                                .size(11)
                                .color(ACCENT_CYAN),
                        )
                        .padding([2, 8])
                        .style(badge_style(ACCENT_CYAN))
                        ._boxed()
                    } else {
                        text("").size(11)._boxed()
                    }
                ]
                .spacing(8),
                text(format!("{}: {}", loc.t("home.endpoint"), ep))
                    .size(13)
                    .color(TEXT_MUTED),
                text(format!("{}: {}", loc.t("configs.fingerprint"), fp))
                    .size(12)
                    .color(TEXT_MUTED),
                actions,
            ]
            .align_x(align)
            .spacing(6),
        )
        .padding(14)
        .width(Length::Fill)
        .style(row_style);

        list_col = list_col.push(card._boxed());
    }

    // Profiles panel: one fixed glass surface with the list scrolling inside it, so
    // the glass never scrolls out of place.
    let profiles_panel = Glass::new(
        container(
            column![
                text(loc.t("configs.title")).size(17).color(TEXT_PRIMARY),
                search_bar,
                scrollable(list_col).height(Length::Fill),
            ]
            .align_x(align)
            .spacing(10),
        )
        .padding(22)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(transparent),
        id::PROFILES_PANEL,
    )
    .rounded(26.0)
    .z(0);

    let mut root = column![import_box, profiles_panel]
        .spacing(14)
        .width(Length::Fill)
        .height(Length::Fill);

    if let Some(msg) = feedback {
        root = root.push(text(msg).size(13).color(STATUS_ERROR)._boxed());
    }

    root._boxed()
}
