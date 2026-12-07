use nsh_auth::{Auth, AuthConfig, MemoryStore, ProviderId, ReqwestHttp, SystemClock};
use nsh_base::theme;
use nsh_core::element::desktop::window;
use nsh_core::prelude::*;
use std::sync::Arc;

#[native_module("rust-app/native")]
fn native(registry: &mut Registry) {
    registry.register::<App>();
}

pub fn auth() -> Auth {
    Auth::new(
        AuthConfig::for_provider(ProviderId::Mock)
            .client_id("nsh-auth-sandbox-client")
            .redirect_uri("nsh.auth.sandbox://callback"),
        Arc::new(MemoryStore::new()),
        Arc::new(SystemClock),
        Arc::new(ReqwestHttp::new().expect("the HTTP client builds")),
    )
}

#[component]
pub fn App() -> impl IntoElement {
    window().id("main").content(|| screen(auth()))
}

pub fn screen(auth: Auth) -> impl IntoElement {
    let status = auth.status;
    let session = auth.session;
    let report = signal("no restore yet".to_owned());
    let restore = move || match auth.restore(ProviderId::Mock) {
        Ok(Some(session)) => report.set(format!(
            "restored {} {}",
            session.provider.as_str(),
            session.scope
        )),
        Ok(None) => report.set("no stored session".to_owned()),
        Err(error) => report.set(format!("restore failed: {error}")),
    };
    view()
        .flex_1()
        .items_center()
        .justify_center()
        .gap_6()
        .bg(move || theme().background)
        .text_color(move || theme().foreground)
        .child(text("nsh-auth"))
        .child(text(move || format!("status {:?}", status.get())))
        .child(text(move || match session.get() {
            Some(session) => format!("session {} {}", session.provider.as_str(), session.scope),
            None => "session none".to_owned(),
        }))
        .child(text(move || report.get()))
        .child(
            view()
                .test_id("restore")
                .role(AccessibilityRole::Button)
                .label("Restore")
                .on_press(restore)
                .child(text("Restore")),
        )
}
