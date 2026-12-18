mod backend;
mod pages;
mod state;

use nsh_base::theme;
use nsh_core::element::{desktop::window as app_window, input};
use nsh_core::prelude::*;
use serde_json::{Value, json};
use state::Ui;

#[native_module("lumi/native")]
fn native(registry: &mut Registry) {
    registry.register::<App>();
}

const TABS: [&str; 6] = ["仪表", "节点", "订阅", "Tailscale", "设置", "分流"];

#[component]
pub fn App() -> impl IntoElement {
    app_window().id("main").content(|| {
        let ui = Ui::new();
        let wide = computed(|| window().width > px(680.));
        view()
            .flex_1()
            .pt(|| nsh_core::element::desktop::title_bar().top)
            .bg(|| theme().background)
            .text_color(|| theme().foreground)
            .child(view().flex_1().p_safe_area().child(dynamic(move || {
                let desktop = wide.get();
                let mut nav = view().gap_1().p_2().bg(|| theme().card);
                if desktop {
                    nav = nav
                        .w(px(172.))
                        .p_4()
                        .child(text("Lumi").text_size(px(26.)).mb_6());
                } else {
                    nav = nav.flex_row();
                }
                let tabs = if is_desktop() { &TABS[..] } else { &TABS[..5] };
                for (i, title) in tabs.iter().enumerate() {
                    let mut tab = view()
                        .rounded(px(12.))
                        .py_3()
                        .items_center()
                        .bg(move || {
                            if ui.tab.get() == i {
                                tint()
                            } else {
                                theme().card
                            }
                        })
                        .active(|s| s.opacity(0.6))
                        .on_press(move || ui.navigate(i))
                        .child(
                            text(*title)
                                .text_size(px(if desktop { 15. } else { 13. }))
                                .text_color(move || {
                                    if ui.tab.get() == i {
                                        ink()
                                    } else {
                                        theme().muted_foreground
                                    }
                                }),
                        );
                    if !desktop {
                        tab = if i == 3 { tab.px_2() } else { tab.flex_1() };
                    }
                    nav = nav.child(tab);
                }
                let body = view()
                    .flex_1()
                    .child(
                        view()
                            .flex_row()
                            .items_center()
                            .justify_between()
                            .p_4()
                            .child(
                                text(move || {
                                    if desktop {
                                        TABS[ui.tab.get()].to_string()
                                    } else {
                                        format!("Lumi   /   {}", TABS[ui.tab.get()])
                                    }
                                })
                                .text_size(px(22.)),
                            )
                            .child(dynamic(move || {
                                if ui.busy.get() {
                                    note("处理中…").into_element()
                                } else if is_desktop() {
                                    button("刷新", false, move || ui.refresh()).into_element()
                                } else {
                                    note("VPN").into_element()
                                }
                            })),
                    )
                    .child(dynamic(move || {
                        let msg = ui.message.get();
                        if msg.is_empty() {
                            view()
                        } else {
                            view()
                                .mx_4()
                                .p_3()
                                .rounded(px(12.))
                                .bg(tint())
                                .on_press(move || ui.message.set(String::new()))
                                .child(text(msg).text_color(ink()))
                        }
                    }))
                    .child(dynamic(move || {
                        scroll().flex_1().child(
                            view()
                                .p_4()
                                .gap_3()
                                .pb_8()
                                .child(pages::page(ui, ui.tab.get())),
                        )
                    }));
                if desktop {
                    view().flex_1().flex_row().child(nav).child(body)
                } else {
                    view().flex_1().child(body).child(nav)
                }
            })))
    })
}

fn tint() -> AdaptiveColor {
    rgb(if dark() { 0x153936 } else { 0xdaf5ec }).into()
}
fn ink() -> AdaptiveColor {
    rgb(if dark() { 0x83e6cc } else { 0x076852 }).into()
}
fn card() -> View {
    view().rounded(px(20.)).p_4().gap_3().bg(|| theme().card)
}
fn note(label: impl Into<String>) -> Text {
    text(label.into())
        .text_size(px(13.))
        .text_color(|| theme().muted_foreground)
}
fn row() -> View {
    view().flex_row().flex_wrap().gap_2().items_center()
}
fn button(label: impl Into<String>, primary: bool, click: impl Fn() + 'static) -> View {
    view()
        .px_3()
        .py_3()
        .items_center()
        .rounded(px(12.))
        .bg(move || if primary { ink() } else { theme().muted })
        .active(|s| s.opacity(0.65))
        .on_press(click)
        .child(text(label.into()).text_size(px(14.)).text_color(move || {
            if primary {
                theme().background
            } else {
                theme().foreground
            }
        }))
}
fn field(value: Signal<String>, hint: &'static str, multi: bool) -> Input {
    input()
        .value(move || value.get())
        .placeholder(hint)
        .placeholder_color(|| Hsla::from(rgb(if dark() { 0x9ba6ae } else { 0x667580 })))
        .multiline(multi)
        .h(px(if multi { 120. } else { 46. }))
        .rounded(px(12.))
        .p_3()
        .bg(|| theme().muted)
        .text_color(|| theme().foreground)
        .on_change(move |s: &str| value.set(s.to_owned()))
}
