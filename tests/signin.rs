mod common;

use common::{CLIENT_ID, MockServer, Setup, mock_config, setup, setup_with};
use nsh_auth::{
    Auth, AuthConfig, AuthError, AuthStatus, LaunchFuture, Launcher, MemoryStore, PendingRedirect,
    ProviderId, Session, SessionStore, UserInfo,
};
use serde_json::json;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy)]
enum Answer {
    Approve,
    Deny,
    Hang,
}

#[derive(Default)]
struct Script {
    answers: Mutex<VecDeque<Answer>>,
    opened: Arc<Mutex<Vec<String>>>,
}

struct Waiting {
    answer: Answer,
    redirect_uri: String,
    opened: Arc<Mutex<Vec<String>>>,
}

impl Launcher for Script {
    fn prepare(
        &self,
        redirect_uri: &str,
        _ephemeral: bool,
    ) -> Result<Box<dyn PendingRedirect>, AuthError> {
        Ok(Box::new(Waiting {
            answer: self
                .answers
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Answer::Hang),
            redirect_uri: redirect_uri.replace(":8914", ":9001"),
            opened: Arc::clone(&self.opened),
        }))
    }
}

impl PendingRedirect for Waiting {
    fn redirect_uri(&self) -> String {
        self.redirect_uri.clone()
    }

    fn open(
        self: Box<Self>,
        url: String,
        state: String,
    ) -> LaunchFuture<'static, Result<String, AuthError>> {
        self.opened.lock().unwrap().push(url);
        Box::pin(async move {
            match self.answer {
                Answer::Approve => Ok(format!("{}?code=code-1&state={state}", self.redirect_uri)),
                Answer::Deny => Ok(format!(
                    "{}?error=access_denied&state={state}",
                    self.redirect_uri
                )),
                Answer::Hang => std::future::pending().await,
            }
        })
    }
}

fn plain(mock: &MockServer) -> AuthConfig {
    let mut config = mock_config(mock);
    config.jwks_url = None;
    config
}

fn scripted(
    config_of: impl FnOnce(&MockServer) -> AuthConfig,
    answers: &[Answer],
) -> (Setup, Arc<Mutex<Vec<String>>>) {
    let script = Script {
        answers: Mutex::new(answers.iter().copied().collect()),
        opened: Arc::default(),
    };
    let opened = Arc::clone(&script.opened);
    let mut setup = setup(config_of);
    setup.auth = setup.auth.with_launcher(Arc::new(script));
    (setup, opened)
}

#[tokio::test]
async fn sign_in_uses_the_launcher_and_its_redirect_uri() {
    let (setup, opened) = scripted(plain, &[Answer::Approve]);
    let session = setup.auth.sign_in(ProviderId::Mock).await.expect("sign in");
    assert_eq!(session.access_token, "at-1");
    assert_eq!(setup.auth.status_code(), "authenticated");
    assert_eq!(
        common::query_pair(&opened.lock().unwrap()[0], "redirect_uri"),
        "http://127.0.0.1:9001/callback"
    );
    let body = setup.mock.requests("/token")[0].body.clone();
    assert!(body.contains("9001"), "{body}");
    assert_eq!(
        setup.store.load_user("mock").unwrap().map(|u| u.sub),
        Some("u1".to_owned())
    );
}

#[tokio::test]
async fn sign_in_times_out_instead_of_hanging() {
    let (setup, _) = scripted(|mock| plain(mock).timeout_ms(50), &[Answer::Hang]);
    let error = setup
        .auth
        .sign_in(ProviderId::Mock)
        .await
        .expect_err("nothing answers");
    assert_eq!(error, AuthError::Timeout);
    assert_eq!(error.code(), "timeout");
    assert_eq!(setup.auth.status.get_untracked(), AuthStatus::Idle);
    assert_eq!(setup.auth.status_code(), "error");
}

#[tokio::test]
async fn cancel_ends_sign_in_with_access_denied_and_no_error_state() {
    let (setup, _) = scripted(plain, &[Answer::Hang]);
    let (result, ()) = tokio::join!(setup.auth.sign_in(ProviderId::Mock), async {
        assert_eq!(setup.auth.status_code(), "authorizing");
        setup.auth.cancel();
    });
    assert_eq!(result, Err(AuthError::AccessDenied));
    assert_eq!(setup.auth.status_code(), "idle");
}

#[tokio::test]
async fn cancel_after_a_refresh_does_not_leave_the_status_refreshing() {
    let (setup, _) = scripted(plain, &[Answer::Approve, Answer::Hang]);
    setup.auth.sign_in(ProviderId::Mock).await.expect("sign in");
    let (refreshed, cancelled) = tokio::join!(
        async {
            let refreshed = setup.auth.refresh().await;
            setup.auth.cancel();
            refreshed
        },
        setup.auth.sign_in(ProviderId::Mock)
    );
    refreshed.expect("the refresh finishes");
    assert_eq!(cancelled, Err(AuthError::AccessDenied));
    assert_eq!(setup.auth.status_code(), "authenticated");
}

#[tokio::test]
async fn a_denied_consent_is_an_error_and_keeps_the_session() {
    let (setup, _) = scripted(plain, &[Answer::Approve, Answer::Deny]);
    setup.auth.sign_in(ProviderId::Mock).await.expect("sign in");
    let error = setup
        .auth
        .sign_in(ProviderId::Mock)
        .await
        .expect_err("denied");
    assert_eq!(error, AuthError::AccessDenied);
    assert_eq!(setup.auth.status_code(), "error");
    assert!(setup.auth.session.get().is_some());
}

#[tokio::test]
async fn a_second_sign_in_rejects_the_first() {
    let (setup, _) = scripted(plain, &[Answer::Hang, Answer::Approve]);
    let (first, second) = tokio::join!(
        setup.auth.sign_in(ProviderId::Mock),
        setup.auth.sign_in(ProviderId::Mock)
    );
    assert!(
        matches!(&first, Err(AuthError::Unknown(message)) if message.contains("newer sign-in")),
        "{first:?}"
    );
    second.expect("the second signs in");
    assert_eq!(setup.auth.status_code(), "authenticated");
}

#[tokio::test]
async fn a_forged_callback_does_not_consume_the_pending_sign_in() {
    let setup = setup(plain);
    let (_, state) = common::authorize_mock(&setup.auth);
    for forged in [
        common::callback("code-1", "forged"),
        format!("{}?error=access_denied&state=forged", common::REDIRECT_URI),
    ] {
        let error = setup
            .auth
            .complete(ProviderId::Mock, &forged)
            .await
            .expect_err("forged");
        assert_eq!(error, AuthError::StateMismatch);
    }
    setup
        .auth
        .complete(ProviderId::Mock, &common::callback("code-1", &state))
        .await
        .expect("the real callback still completes");
}

fn stored(expires_at: i64, refresh_token: Option<&str>) -> Session {
    Session {
        provider: ProviderId::Mock,
        access_token: "old".to_owned(),
        refresh_token: refresh_token.map(str::to_owned),
        id_token: None,
        expires_at,
        scope: "openid".to_owned(),
    }
}

fn with_stored(session: Session) -> Setup {
    let store = Arc::new(MemoryStore::new());
    store.save("mock", &session).unwrap();
    setup_with(plain, store)
}

#[tokio::test]
async fn resume_restores_the_user() {
    let setup = with_stored(stored(0, None));
    setup
        .store
        .save_user(
            "mock",
            Some(&UserInfo {
                sub: "u9".to_owned(),
                name: Some("Kept".to_owned()),
                email: None,
                email_verified: None,
                picture: None,
                raw: json!({}),
            }),
        )
        .unwrap();
    let session = setup.auth.resume(ProviderId::Mock).await.expect("resume");
    assert_eq!(session.map(|s| s.access_token), Some("old".to_owned()));
    assert_eq!(
        setup.auth.user.get_untracked().and_then(|u| u.name),
        Some("Kept".to_owned())
    );
}

#[tokio::test]
async fn resume_fetches_the_user_for_a_session_stored_without_one() {
    let setup = with_stored(stored(0, None));
    setup.auth.resume(ProviderId::Mock).await.expect("resume");
    assert_eq!(
        setup.auth.user.get_untracked().map(|u| u.sub),
        Some("u1".to_owned())
    );
}

#[tokio::test]
async fn resume_refreshes_an_expired_session() {
    let setup = with_stored(stored(1, Some("rt-0")));
    let session = setup.auth.resume(ProviderId::Mock).await.expect("resume");
    assert_eq!(session.map(|s| s.access_token), Some("at-1".to_owned()));
}

#[tokio::test]
async fn resume_keeps_an_expired_session_when_the_server_fails() {
    let setup = with_stored(stored(1, Some("rt-0")));
    setup.mock.set("/token", 503, "down".to_owned());
    let session = setup.auth.resume(ProviderId::Mock).await.expect("resume");
    assert_eq!(session.map(|s| s.access_token), Some("old".to_owned()));
    assert!(setup.store.load("mock").unwrap().is_some());
}

#[tokio::test]
async fn resume_signs_out_when_the_refresh_token_is_revoked() {
    let setup = with_stored(stored(1, Some("rt-0")));
    setup
        .mock
        .set("/token", 400, json!({"error": "invalid_grant"}).to_string());
    let session = setup.auth.resume(ProviderId::Mock).await.expect("resume");
    assert_eq!(session, None);
    assert_eq!(setup.store.load("mock").unwrap(), None);
}

#[tokio::test]
async fn a_refused_code_is_invalid_grant_unless_it_expired() {
    for (description, expected) in [
        ("bad verification code", AuthError::InvalidGrant),
        ("authorization code has expired", AuthError::ExpiredCode),
    ] {
        let setup = setup(plain);
        let (_, state) = common::authorize_mock(&setup.auth);
        setup.mock.set(
            "/token",
            400,
            json!({"error": "invalid_grant", "error_description": description}).to_string(),
        );
        let error = setup
            .auth
            .complete(ProviderId::Mock, &common::callback("code-1", &state))
            .await
            .expect_err("refused");
        assert_eq!(error, expected, "{description}");
    }
}

#[tokio::test]
async fn discovery_fills_the_endpoints_of_an_issuer() {
    let (setup, opened) = scripted(plain, &[Answer::Approve]);
    let base = setup.mock.base.clone();
    setup.mock.set(
        "/.well-known/openid-configuration",
        200,
        json!({
            "issuer": base,
            "authorization_endpoint": format!("{base}/discovered-authorize"),
            "token_endpoint": format!("{base}/token"),
            "jwks_uri": format!("{base}/jwks"),
        })
        .to_string(),
    );
    setup.auth.register(
        AuthConfig::oidc(&base)
            .client_id(CLIENT_ID)
            .redirect_uri(common::REDIRECT_URI),
    );
    setup.auth.sign_in(ProviderId::Oidc).await.expect("sign in");
    assert!(opened.lock().unwrap()[0].starts_with(&format!("{base}/discovered-authorize?")));
    assert!(setup.store.load("generic_oidc").unwrap().is_some());
}

#[tokio::test]
async fn discovery_refuses_another_issuer() {
    let setup = setup(plain);
    let base = setup.mock.base.clone();
    setup.mock.set(
        "/.well-known/openid-configuration",
        200,
        json!({
            "issuer": "https://attacker.example.test",
            "authorization_endpoint": "https://attacker.example.test/a",
            "token_endpoint": "https://attacker.example.test/t",
            "jwks_uri": "https://attacker.example.test/k",
        })
        .to_string(),
    );
    setup
        .auth
        .register(AuthConfig::oidc(&base).client_id(CLIENT_ID));
    let error = setup
        .auth
        .discover(ProviderId::Oidc)
        .await
        .expect_err("issuer mismatch");
    assert!(error.to_string().contains("issuer"), "{error}");
}

async fn signed_out_requests(provider: ProviderId, path: &str) -> (Setup, Vec<common::Recorded>) {
    let setup = setup(|mock| {
        let mut config = AuthConfig::for_provider(provider)
            .client_id(CLIENT_ID)
            .redirect_uri(common::REDIRECT_URI);
        config.revoke_url = Some(mock.url(path));
        config
    });
    let mut session = stored(0, Some("rt-9"));
    session.provider = provider;
    setup.auth.session.set(Some(session));
    setup.mock.set(path, 200, "{}".to_owned());
    setup.auth.sign_out().await.expect("sign out");
    let requests = setup.mock.requests(path);
    (setup, requests)
}

#[tokio::test]
async fn x_and_discord_revocation_name_the_client() {
    for provider in [ProviderId::X, ProviderId::Discord] {
        let (_, requests) = signed_out_requests(provider, "/revoke").await;
        let body = &requests[0].body;
        assert!(body.contains("token=rt-9"), "{body}");
        assert!(body.contains(&format!("client_id={CLIENT_ID}")), "{body}");
    }
}

#[tokio::test]
async fn facebook_revocation_deletes_the_permissions() {
    let (_, requests) = signed_out_requests(ProviderId::Facebook, "/me/permissions").await;
    assert_eq!(requests[0].method, "DELETE");
}

#[tokio::test]
async fn github_revocation_sends_the_access_token_to_the_broker() {
    let setup = setup(|mock| {
        AuthConfig::for_provider(ProviderId::Github)
            .client_id(CLIENT_ID)
            .redirect_uri(common::REDIRECT_URI)
            .broker_url(mock.url("/broker"))
    });
    let mut session = stored(0, Some("rt-9"));
    session.provider = ProviderId::Github;
    setup.auth.session.set(Some(session));
    setup.mock.set("/broker", 200, "{}".to_owned());
    setup.auth.sign_out().await.expect("sign out");
    let body = setup.mock.requests("/broker")[0].body.clone();
    assert!(body.contains("\"token\":\"old\""), "{body}");
    assert!(body.contains("\"access_token\""), "{body}");
}

#[tokio::test]
async fn a_relayed_sign_in_binds_the_state_to_the_verifier() {
    let (setup, opened) = scripted(
        |mock| {
            plain(mock)
                .redirect_uri("https://broker.example.test/callback/google")
                .return_uri("app.example:/callback")
        },
        &[Answer::Approve],
    );
    setup.auth.sign_in(ProviderId::Mock).await.expect("sign in");
    let url = opened.lock().unwrap()[0].clone();
    assert_eq!(
        common::query_pair(&url, "redirect_uri"),
        "https://broker.example.test/callback/google"
    );
    let state = common::query_pair(&url, "state");
    let challenge = common::query_pair(&url, "code_challenge");
    assert!(state.ends_with(&format!(".{challenge}")), "{state}");
    let body = setup.mock.requests("/token")[0].body.clone();
    assert!(body.contains("code_verifier="), "{body}");
    assert!(body.contains("broker.example.test"), "{body}");
}

#[test]
fn status_and_provider_names_match_the_typescript_ones() {
    assert_eq!(AuthStatus::Idle.code(), "idle");
    assert_eq!(AuthStatus::SignedOut.code(), "idle");
    assert_eq!(AuthStatus::Authorizing.code(), "authorizing");
    assert_eq!(AuthStatus::SigningIn.code(), "exchanging");
    assert_eq!(AuthStatus::SignedIn.code(), "authenticated");
    assert_eq!(AuthStatus::Refreshing.code(), "refreshing");
    assert_eq!(ProviderId::Oidc.as_str(), "oidc");
    let _: Option<Auth> = None;
}
