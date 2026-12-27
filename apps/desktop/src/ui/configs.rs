use iced::widget::{button, column, container, row, scrollable, text, text_input};
use iced::{Element, Length};
use upn_shared::{Localizer, ProfileSummary};

use crate::theme::{align_for, card_style, ltr_isolate, ACCENT_CYAN, STATUS_ERROR, TEXT_MUTED, TEXT_PRIMARY};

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

    let import_box = container(
        column![
            text(loc.t("action.import")).size(16).color(TEXT_PRIMARY),
            text_input(loc.t("configs.uri_placeholder"), uri_input)
                .on_input(on_uri_change)
                .padding(10),
            text_input(loc.t("configs.password_prompt"), password_input)
                .secure(true)
                .on_input(on_password_change)
                .padding(10),
            button(text(loc.t("action.import"))).on_press(on_import),
        ]
        .align_x(align)
        .spacing(10),
    )
    .padding(16)
    .width(Length::Fill)
    .style(card_style);

    let search_bar = text_input(loc.t("configs.search"), search_query)
        .on_input(on_search)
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

        let mut actions = row![
            button(text(loc.t("action.select"))).on_press(on_select(p.profile_id.clone())),
        ]
        .spacing(8);

        if !p.active {
            if pending_delete_id == Some(p.profile_id.as_str()) {
                actions = actions
                    .push(
                        button(text(loc.t("action.confirm_delete")))
                            .on_press(on_confirm_delete(p.profile_id.clone())),
                    )
                    .push(button(text(loc.t("action.cancel"))).on_press(on_cancel_delete.clone()));
            } else {
                actions = actions.push(
                    button(text(loc.t("action.delete")))
                        .on_press(on_request_delete(p.profile_id.clone())),
                );
            }
        }

        let card = container(
            column![
                row![
                    text(&p.profile_name).size(16).color(TEXT_PRIMARY),
                    if p.active {
                        text(format!(" [{}]", loc.t("configs.active_badge")))
                            .size(13)
                            .color(ACCENT_CYAN)
                    } else {
                        text("").size(13)
                    }
                ]
                .spacing(6),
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
        .style(card_style);

        list_col = list_col.push(card);
    }

    let mut root = column![
        text(loc.t("configs.title")).size(22).color(TEXT_PRIMARY),
        import_box,
        search_bar,
        scrollable(list_col).height(Length::Fill),
    ]
    .align_x(align)
    .spacing(12);

    if let Some(msg) = feedback {
        root = root.push(text(msg).size(13).color(STATUS_ERROR));
    }

    root.into()
}
