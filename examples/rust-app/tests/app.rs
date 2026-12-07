use std::sync::Arc;
use std::time::SystemTime;

use nsh_auth::{
    AuthConfig, MemoryStore, ProviderId, ReqwestHttp, Session, SessionStore, SystemClock,
};
use nsh_core::prelude::*;
use nsh_engine::{Clock, EngineConfig, Root};
use nsh_testing::Headless;

fn stored_auth() -> nsh_auth::Auth {
    let store = MemoryStore::new();
    store
        .save(
            "mock",
            &Session {
                provider: ProviderId::Mock,
                access_token: "at-1".to_owned(),
                refresh_token: None,
                id_token: None,
                expires_at: 1_767_258_000_000,
                scope: "openid email profile".to_owned(),
            },
        )
        .expect("seed the store");
    nsh_auth::Auth::new(
        AuthConfig::for_provider(ProviderId::Mock)
            .client_id("nsh-auth-sandbox-client")
            .redirect_uri("nsh.auth.sandbox://callback"),
        Arc::new(store),
        Arc::new(SystemClock),
        Arc::new(ReqwestHttp::new().expect("the HTTP client builds")),
    )
}

#[component]
pub fn TestApp() -> impl IntoElement {
    rust_app::screen(stored_auth())
}

#[test]
fn restore_shows_the_stored_session() -> Result<(), String> {
    let config = EngineConfig {
        clock: Clock::manual(SystemTime::UNIX_EPOCH),
        ..EngineConfig::new(Root::of::<TestApp>())
    };
    let mut app = Headless::start(config).map_err(|e| format!("the engine did not start: {e}"))?;
    app.wait_for("session none")?;
    app.press("id:restore").map_err(|e| e.to_string())?;
    app.wait_for("session mock openid email profile")?;
    app.wait_for("status SignedIn")?;
    Ok(())
}
