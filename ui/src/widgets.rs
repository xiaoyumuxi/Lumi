//! Controls shared by the desktop and Android pages.
use super::*;
use nsh_base::{SelectEntry, SelectItem, select};

/// Stands in for an absent part without taking a gap in its parent.
pub(crate) fn nothing() -> View {
    view().absolute()
}

pub(crate) fn status_label(label: &'static str, tone: Tone) -> View {
    row().gap_1p5()
        .child(view().size(px(7.)).rounded_full().bg(move || tone_bg(tone)))
        .child(text(label).text_xs().text_color(|| theme().foreground))
}

/// A compact action for repeated rows. Include the target in its spoken name.
pub(crate) fn row_action(label: &'static str, target: &str, click: impl Fn() + 'static) -> View {
    view().child(
        nsh_base::button()
            .accessibility_label(format!("{label} {target}"))
            .on_press(move |_: &()| click())
            .h(px(30.))
            .px_2()
            .items_center()
            .justify_center()
            .rounded_md()
            .border(px(1.))
            .border_color(|| theme().border)
            .bg(|| theme().card)
            .transition_colors()
            .hover(|s| s.bg(|| theme().secondary))
            .active(|s| s.bg(|| theme().accent))
            .focus_visible(|s| s.border_color(|| theme().ring))
            .child(text(label).text_xs().text_color(|| theme().foreground)),
    )
}

/// An on/off setting that applies at once.
pub(crate) fn toggle(on: bool, label: impl Into<String>, click: impl Fn() + 'static) -> View {
    let label = label.into();
    view()
        .role(AccessibilityRole::Switch)
        .label(label)
        .accessibility_state(move || AccessibilityState {
            checked: Some(if on { Checked::True } else { Checked::False }),
            ..Default::default()
        })
        .flex_shrink_0()
        .w(px(38.))
        .h(px(22.))
        .rounded(px(11.))
        .p(px(2.))
        .hit_slop(Edges::all(px(8.)))
        .bg(move || {
            if on {
                theme().primary
            } else {
                theme().muted_foreground.opacity(0.4)
            }
        })
        .active(|s| s.opacity(0.7))
        .on_press(click)
        .child(
            view()
                .size(px(18.))
                .ml(px(if on { 16. } else { 0. }))
                .rounded(px(9.))
                .bg(AdaptiveColor::from(rgb(0xffffff)))
                .shadow_xs(),
        )
}

/// One value out of a list: a popup on desktop, a sheet at the bottom on
/// phones. `items` are `(value, title)`; long lists can be searched.
pub(crate) fn choice(
    label: &'static str,
    items: Vec<(String, String)>,
    value: &str,
    change: impl Fn(String) + 'static,
) -> View {
    let title = items
        .iter()
        .find(|(id, _)| id == value)
        .map(|(_, title)| title.clone())
        .unwrap_or_else(|| "请选择".into());
    let searchable = items.len() > 10;
    let items: Vec<_> = items
        .into_iter()
        .map(|(id, title)| SelectItem::new(id, title))
        .collect();
    let row_height = if is_desktop() { 32. } else { 48. };
    let trigger = view()
        .flex_row()
        .items_center()
        .gap_2()
        .min_h(px(if is_desktop() { 34. } else { 44. }))
        .px_3()
        .rounded(px(9.))
        .border(px(1.))
        .border_color(|| theme().input)
        .bg(|| theme().card)
        .hover(|s| s.bg(|| theme().secondary))
        .child(
            view().flex_1().min_w(px(0.)).child(
                text(title)
                    .text_size(px(if is_desktop() { 12. } else { 14. }))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(|| theme().foreground)
                    .truncate(),
            ),
        )
        .child(icon(Icon::ChevronDown, 13., || theme().muted_foreground));
    view().min_w(px(0.)).child(
        select()
            .items(items)
            .value(value.to_owned())
            .searchable(searchable)
            .search_placeholder("搜索")
            .accessibility_label(label)
            .popup_style(|s| {
                s.bg(theme().popover)
                    .border(px(1.))
                    .border_color(theme().border)
                    .rounded(px(12.))
                    .p(px(5.))
                    .shadow_lg()
            })
            .backdrop_style(|s| s.bg(rgba(0x0000_0066)))
            .search_style(|s| {
                s.h(px(36.))
                    .px(px(10.))
                    .mb(px(4.))
                    .rounded(px(8.))
                    .bg(token_color("surface"))
                    .text_color(theme().foreground)
            })
            .list_style(|s| s.max_h(px(360.)))
            .item_class("rounded-lg focus:bg-accent selected:bg-accent")
            .render_item(move |e: &SelectEntry| {
                view()
                    .min_h(px(row_height))
                    .px(px(10.))
                    .justify_center()
                    .child(
                        text(e.title.clone())
                            .text_size(px(if is_desktop() { 12.5 } else { 15. }))
                            .text_color(|| theme().popover_foreground)
                            .truncate(),
                    )
            })
            .empty(view().p_3().child(note("没有匹配的选项")))
            .trigger(trigger)
            .on_change(move |v: &Option<SharedString>| {
                if let Some(v) = v {
                    change(v.to_string());
                }
            }),
    )
}

/// A labelled line with its control at the end.
pub(crate) fn control_row(
    label: impl Into<String>,
    desc: impl Into<String>,
    control: View,
) -> View {
    let desc = desc.into();
    let mut info = view().flex_1().min_w(px(120.)).gap(px(2.)).child(
        text(label.into())
            .text_size(px(13.))
            .font_weight(FontWeight::MEDIUM)
            .text_color(|| theme().foreground),
    );
    if !desc.is_empty() {
        info = info.child(note(desc).text_size(px(11.5)));
    }
    view()
        .flex_row()
        .items_center()
        .gap_3()
        .min_w(px(0.))
        .child(info)
        .child(control)
}

/// A button that asks once more before a change that cannot be undone.
/// `key` names the target, so moving elsewhere never confirms the wrong one.
pub(crate) fn confirm_button(
    ui: Ui,
    key: String,
    label: &'static str,
    confirm: &'static str,
    click: impl Fn() + 'static,
) -> View {
    let armed = ui.confirm.get().as_ref() == Some(&key);
    let action = button(if armed { confirm } else { label }, armed, move || {
        if armed {
            ui.confirm.set(None);
            click();
        } else {
            ui.confirm.set(Some(key.clone()));
        }
    });
    if !armed {
        return action;
    }
    row()
        .gap_1p5()
        .child(action.bg(|| tone_bg(Tone::Red)))
        .child(button("取消", false, move || ui.confirm.set(None)))
}
