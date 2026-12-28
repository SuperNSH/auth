#![cfg(target_arch = "wasm32")]

use nsh_auth::{
    Auth, AuthConfig, AuthError, BoxFuture, Http, HttpReply, LaunchFuture, Launcher, MemoryStore,
    PendingRedirect, PlatformLauncher, ProviderId, SystemClock,
};
use nsh_core::element::reactive::{Entered, Runtime};
use std::rc::Rc;
use std::sync::Arc;
use wasm_bindgen_futures::JsFuture;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_browser);

const REDIRECT: &str = "http://localhost/callback";

async fn pause(ms: i32) {
    let promise = js_sys::Promise::new(&mut |resolve, _| {
        web_sys::window()
            .expect("window")
            .set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, ms)
            .expect("timer");
    });
    JsFuture::from(promise).await.expect("timer fires");
}

struct Canned;

fn answer<'a>(body: &'static str) -> BoxFuture<'a, Result<HttpReply, AuthError>> {
    let body = Rc::new(body);
    Box::pin(async move {
        pause(1).await;
        Ok(HttpReply {
            status: 200,
            body: (*body).to_owned(),
        })
    })
}

impl Http for Canned {
    fn post_form<'a>(
        &'a self,
        _url: &'a str,
        _form: &'a [(&'a str, String)],
        _bearer: Option<&'a str>,
    ) -> BoxFuture<'a, Result<HttpReply, AuthError>> {
        answer(r#"{"access_token":"web-access","expires_in":3600}"#)
    }

    fn get_json<'a>(
        &'a self,
        _url: &'a str,
        _bearer: Option<&'a str>,
    ) -> BoxFuture<'a, Result<HttpReply, AuthError>> {
        answer(r#"{"sub":"web-user"}"#)
    }

    fn post_json<'a>(
        &'a self,
        _url: &'a str,
        _body: &'a serde_json::Value,
        _bearer: Option<&'a str>,
    ) -> BoxFuture<'a, Result<HttpReply, AuthError>> {
        answer("{}")
    }

    fn delete<'a>(
        &'a self,
        _url: &'a str,
        _bearer: &'a str,
    ) -> BoxFuture<'a, Result<HttpReply, AuthError>> {
        answer("{}")
    }
}

struct Returning;

struct ReturningRedirect(Box<dyn PendingRedirect>);

impl Launcher for Returning {
    fn prepare(
        &self,
        redirect_uri: &str,
        ephemeral: bool,
    ) -> Result<Box<dyn PendingRedirect>, AuthError> {
        let inner = PlatformLauncher.prepare(redirect_uri, ephemeral)?;
        Ok(Box::new(ReturningRedirect(inner)))
    }
}

impl PendingRedirect for ReturningRedirect {
    fn redirect_uri(&self) -> String {
        self.0.redirect_uri()
    }

    fn open(
        self: Box<Self>,
        url: String,
        state: String,
    ) -> LaunchFuture<'static, Result<String, AuthError>> {
        let href = format!("{}?code=web-code&state={state}", self.0.redirect_uri());
        wasm_bindgen_futures::spawn_local(async move {
            pause(500).await;
            let channel = web_sys::BroadcastChannel::new("nsh-auth").expect("channel");
            channel
                .post_message(&wasm_bindgen::JsValue::from_str(&href))
                .expect("post");
            channel.close();
        });
        self.0.open(url, state)
    }
}

fn config() -> AuthConfig {
    let mut config = AuthConfig::for_provider(ProviderId::Mock)
        .client_id("web-client")
        .redirect_uri(REDIRECT);
    config.auth_url = "http://localhost:9/authorize".to_owned();
    config.token_url = "http://localhost:9/token".to_owned();
    config.userinfo_url = Some("http://localhost:9/userinfo".to_owned());
    config.jwks_url = None;
    config.revoke_url = None;
    config
}

fn auth() -> (Auth, Entered) {
    let runtime: &'static Runtime = Box::leak(Box::default());
    let entered = runtime.enter();
    let (_owner, auth) = nsh_core::element::create_root(|| {
        Auth::new(
            config(),
            Arc::new(MemoryStore::new()),
            Arc::new(SystemClock),
            Arc::new(Canned),
        )
    });
    (auth, entered)
}

#[wasm_bindgen_test]
fn the_clock_and_the_authorize_request_work_in_a_browser() {
    let (auth, _entered) = auth();
    let request = auth.authorize_request(ProviderId::Mock).expect("authorize");
    assert!(request.url.contains("code_challenge="));
}

#[wasm_bindgen_test]
async fn a_popup_sign_in_completes_from_the_redirect_page() {
    let (auth, _entered) = auth();
    let auth = auth.with_launcher(Arc::new(Returning));
    let session = auth.sign_in(ProviderId::Mock).await.expect("sign in");
    assert_eq!(session.access_token, "web-access");
    assert!(session.expires_at > 1_767_000_000_000);
    assert_eq!(auth.status_code(), "authenticated");
}
