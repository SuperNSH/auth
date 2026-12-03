mod browser;
mod flow;
mod loopback;
mod nsh_http_transport;
mod options;
mod session_store;
mod ui;

#[cfg(test)]
mod tests;

pub use flow::print_authorize_url;
pub use options::{Options, USAGE};

use nsh_base::theme;
use nsh_core::element::desktop::window as app_window;
use nsh_core::prelude::*;

use crate::flow::{Launcher, sign_in};

#[native_module("host-desktop/native")]
fn native(registry: &mut Registry) {
    registry.register::<App>();
}

#[component]
pub fn App() -> impl IntoElement {
    let launcher = Launcher::connect();
    if let Ok(launcher) = &launcher
        && let Some(provider) = launcher.startup_provider
    {
        sign_in(launcher, provider);
    }
    app_window()
        .id("main")
        .title("nsh-auth desktop")
        .default_size(Size::new(px(480.0), px(640.0)))
        .content(move || match &launcher {
            Ok(launcher) => view()
                .flex_1()
                .bg(move || theme().background)
                .text_color(move || theme().foreground)
                .child(ui::launcher_screen(launcher.clone()))
                .into_element(),
            Err(message) => start_error(message.clone()).into_element(),
        })
}

fn start_error(message: String) -> impl IntoElement {
    view()
        .flex_1()
        .bg(move || theme().background)
        .text_color(move || theme().destructive)
        .p_6()
        .items_center()
        .justify_center()
        .child(text(message).text_sm())
}
