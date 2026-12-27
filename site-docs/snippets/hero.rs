use std::rc::Rc;
use std::sync::Arc;

use nsh_auth::{Auth, AuthConfig, AuthError, MemoryStore, ProviderId, ReqwestHttp, Session, SystemClock};
use nsh_core::element::{next_url_scheme_open_for, open_url};
use nsh_core::prelude::*;

pub fn microsoft_auth() -> Auth {
    Auth::new(
        AuthConfig::for_provider(ProviderId::Microsoft)
            .client_id("your-client-id")
            .redirect_uri("com.example.app://callback"),
        Arc::new(MemoryStore::new()),
        Arc::new(SystemClock),
        Arc::new(ReqwestHttp::new().expect("HTTP client")),
    )
}

pub async fn sign_in(auth: &Auth) -> Result<Session, AuthError> {
    let request = auth.authorize_request(ProviderId::Microsoft)?;
    let callback = next_url_scheme_open_for("com.example.app");
    if !open_url(request.url).await {
        return Err(AuthError::NoLauncher);
    }
    auth.complete(ProviderId::Microsoft, &callback.await).await
}

#[component]
pub fn SignInScreen() -> impl IntoElement {
    let auth = Rc::new(microsoft_auth());
    let status = auth.status;
    view()
        .child(text(move || format!("{:?}", status.get())))
        .child(
            view()
                .role(AccessibilityRole::Button)
                .on_press(move || {
                    let auth = auth.clone();
                    spawn(async move {
                        let _ = sign_in(&auth).await;
                    });
                })
                .child(text("Continue with Microsoft")),
        )
}
