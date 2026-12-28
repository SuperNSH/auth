mod common;

use common::{arm_token, callback, mock_config, query_pair, setup, sign_in};
use nsh_auth::{AuthError, AuthStatus, ProviderId, Session, SessionStore};
use serde_json::json;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

#[tokio::test]
async fn refresh_updates_the_session_and_the_store() {
    let setup = setup(mock_config);
    sign_in(&setup).await;
    setup.mock.set(
        "/token",
        200,
        json!({"access_token": "at-2", "refresh_token": "rt-2", "expires_in": 3600}).to_string(),
    );

    let session = setup.auth.refresh().await.expect("refresh");

    assert_eq!(session.access_token, "at-2");
    assert_eq!(session.refresh_token.as_deref(), Some("rt-2"));
    assert_eq!(session.expires_at, common::NOW_MS + 3_600_000);
    assert!(session.id_token.is_some());
    assert_eq!(setup.auth.session.get_untracked().as_ref(), Some(&session));
    assert_eq!(setup.store.load("mock").unwrap().as_ref(), Some(&session));
    assert_eq!(setup.auth.status.get_untracked(), AuthStatus::SignedIn);

    let body = setup.mock.requests("/token")[1].body.clone();
    assert!(body.contains("grant_type=refresh_token"), "{body}");
    assert!(body.contains("refresh_token=rt-1"), "{body}");
    assert!(body.contains(common::CLIENT_ID), "{body}");
    assert!(!body.to_ascii_lowercase().contains("secret"), "{body}");
}

#[tokio::test]
async fn eight_parallel_refreshes_share_one_token_request() {
    let setup = setup(mock_config);
    sign_in(&setup).await;
    setup.mock.set(
        "/token",
        200,
        json!({"access_token": "at-2", "refresh_token": "rt-2", "expires_in": 3600}).to_string(),
    );

    // Hold the request so every caller reaches the same flight.
    setup.mock.set_delay("/token", 250);

    let auth = &setup.auth;
    let (a, b, c, d, e, f, g, h) = tokio::join!(
        auth.refresh(),
        auth.refresh(),
        auth.refresh(),
        auth.refresh(),
        auth.refresh(),
        auth.refresh(),
        auth.refresh(),
        auth.refresh(),
    );
    for result in [a, b, c, d, e, f, g, h] {
        let session = result.expect("every caller shares the one refresh");
        assert_eq!(session.access_token, "at-2");
    }

    let refreshes = setup
        .mock
        .requests("/token")
        .iter()
        .filter(|recorded| recorded.body.contains("grant_type=refresh_token"))
        .count();
    assert_eq!(refreshes, 1, "eight callers, exactly one HTTP refresh");
    assert_eq!(
        setup.auth.session.get_untracked().unwrap().access_token,
        "at-2"
    );
}

#[tokio::test]
async fn revoked_refresh_token_signs_out() {
    let setup = setup(mock_config);
    sign_in(&setup).await;
    setup
        .mock
        .set("/token", 400, json!({"error": "invalid_grant"}).to_string());

    let error = setup
        .auth
        .refresh()
        .await
        .expect_err("a revoked grant fails");

    assert_eq!(error, AuthError::InvalidGrant);
    assert_eq!(setup.auth.session.get_untracked(), None);
    assert_eq!(setup.auth.user.get_untracked(), None);
    assert_eq!(setup.auth.status.get_untracked(), AuthStatus::SignedOut);
    assert_eq!(
        setup.auth.error.get_untracked(),
        Some(AuthError::InvalidGrant)
    );
    assert_eq!(
        setup.store.load("mock").unwrap(),
        None,
        "the dead session is dropped"
    );
}

#[tokio::test]
async fn refresh_omitting_refresh_token_keeps_the_previous_one() {
    let setup = setup(mock_config);
    sign_in(&setup).await;
    setup.mock.set(
        "/token",
        200,
        json!({"access_token": "at-2", "expires_in": 3600}).to_string(),
    );

    let session = setup.auth.refresh().await.expect("refresh");

    assert_eq!(session.access_token, "at-2");
    assert_eq!(session.refresh_token.as_deref(), Some("rt-1"));
    let stored = setup.store.load("mock").unwrap().expect("stored session");
    assert_eq!(stored.refresh_token.as_deref(), Some("rt-1"));

    setup.mock.set(
        "/token",
        200,
        json!({"access_token": "at-3", "refresh_token": "rt-3", "expires_in": 3600}).to_string(),
    );
    let session = setup
        .auth
        .refresh()
        .await
        .expect("refresh with the kept token");
    assert_eq!(session.refresh_token.as_deref(), Some("rt-3"));
    let body = setup.mock.requests("/token")[2].body.clone();
    assert!(body.contains("refresh_token=rt-1"), "{body}");
}

#[tokio::test]
async fn refresh_without_a_session_or_token_fails_cleanly() {
    let setup = setup(mock_config);
    let error = setup.auth.refresh().await.expect_err("no session");
    assert!(matches!(error, AuthError::Unknown(message) if message.contains("no session")));

    let session = Session {
        provider: ProviderId::Github,
        access_token: "gh".to_owned(),
        refresh_token: None,
        id_token: None,
        expires_at: 0,
        scope: String::new(),
    };
    setup.auth.session.set(Some(session));
    let error = setup.auth.refresh().await.expect_err("no refresh token");
    assert_eq!(error, AuthError::InvalidGrant);
    assert!(setup.auth.session.get_untracked().is_some());
}

async fn re_sign_in(setup: &common::Setup, access_token: &str, refresh_token: &str) -> Session {
    let mut config = mock_config(&setup.mock);
    config.token_url = setup.mock.url("/token2");
    setup.auth.register(config);
    let request = setup
        .auth
        .authorize_request(ProviderId::Mock)
        .expect("authorize");
    let nonce = query_pair(&request.url, "nonce");
    let state = query_pair(&request.url, "state");
    arm_token(
        &setup.mock,
        "/token2",
        access_token,
        Some(refresh_token),
        Some(&nonce),
    );
    setup
        .auth
        .complete(ProviderId::Mock, &callback("code-2", &state))
        .await
        .expect("second sign in")
}

fn poll_until_ready<F: Future>(mut future: Pin<&mut F>, cx: &mut Context<'_>) -> Option<F::Output> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match future.as_mut().poll(cx) {
            Poll::Ready(output) => return Some(output),
            Poll::Pending if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Poll::Pending => return None,
        }
    }
}

#[tokio::test]
async fn an_orphaned_flight_is_not_joined_by_a_newer_session() {
    let setup = setup(mock_config);
    sign_in(&setup).await;

    setup.mock.set(
        "/token",
        200,
        json!({"access_token": "at-2", "refresh_token": "rt-2", "expires_in": 3600}).to_string(),
    );
    setup.mock.set_delay("/token", 400);
    let mut cx = Context::from_waker(Waker::noop());
    {
        let mut first = std::pin::pin!(setup.auth.refresh());
        assert!(
            first.as_mut().poll(&mut cx).is_pending(),
            "the slow refresh starts its flight"
        );
    }

    let fresh = re_sign_in(&setup, "at-9", "rt-9").await;
    assert_eq!(setup.auth.session.get_untracked().as_ref(), Some(&fresh));

    arm_token(&setup.mock, "/token2", "at-10", Some("rt-10"), None);
    let session = setup.auth.refresh().await.expect("refresh the new session");
    assert_eq!(session.access_token, "at-10");
    assert_eq!(
        setup.auth.session.get_untracked().unwrap().access_token,
        "at-10"
    );
    assert_eq!(
        setup.store.load("mock").unwrap().unwrap().access_token,
        "at-10"
    );
}

#[tokio::test]
async fn a_stale_refresh_answer_is_not_applied_over_a_newer_session() {
    let setup = setup(mock_config);
    sign_in(&setup).await;

    setup.mock.set(
        "/token",
        200,
        json!({"access_token": "at-2", "refresh_token": "rt-2", "expires_in": 3600}).to_string(),
    );
    setup.mock.set_delay("/token", 400);
    let mut cx = Context::from_waker(Waker::noop());
    let mut first = std::pin::pin!(setup.auth.refresh());
    assert!(first.as_mut().poll(&mut cx).is_pending());

    let fresh = re_sign_in(&setup, "at-9", "rt-9").await;

    let late = poll_until_ready(first.as_mut(), &mut cx).expect("the slow refresh finishes");
    assert_eq!(
        late.expect("the old token still refreshes").access_token,
        "at-2"
    );
    assert_eq!(setup.auth.session.get_untracked().as_ref(), Some(&fresh));
    assert_eq!(setup.store.load("mock").unwrap().as_ref(), Some(&fresh));
}

#[test]
fn retryability_classifies_transient_and_fatal_errors() {
    for transient in [
        AuthError::Network("connection reset".to_owned()),
        AuthError::ServerError("503".to_owned()),
    ] {
        assert!(transient.is_retryable(), "{transient:?}");
    }
    for fatal in [
        AuthError::AccessDenied,
        AuthError::StateMismatch,
        AuthError::NonceMismatch,
        AuthError::ExpiredCode,
        AuthError::InvalidGrant,
        AuthError::BrokerError("broker returned status 401".to_owned()),
        AuthError::StoreError("disk full".to_owned()),
        AuthError::NoLauncher,
        AuthError::Unknown("odd shape".to_owned()),
    ] {
        assert!(!fatal.is_retryable(), "{fatal:?}");
    }
}

#[tokio::test]
async fn a_server_error_during_refresh_is_transient_and_keeps_the_session() {
    let setup = setup(mock_config);
    sign_in(&setup).await;
    setup.mock.set("/token", 503, "backend on fire".to_owned());

    let error = setup
        .auth
        .refresh()
        .await
        .expect_err("5xx fails the refresh");

    assert!(matches!(error, AuthError::ServerError(_)), "{error:?}");
    assert!(error.is_retryable());
    let message = format!("{error}");
    assert!(message.contains("503"), "{message}");
    assert!(!message.contains("backend on fire"), "{message}");
    let session = setup.auth.session.get_untracked().expect("session intact");
    assert_eq!(session.access_token, "at-1");
    assert_eq!(
        setup.store.load("mock").unwrap().unwrap().access_token,
        "at-1"
    );
    assert_eq!(setup.auth.status.get_untracked(), AuthStatus::SignedIn);

    setup.mock.set(
        "/token",
        200,
        json!({"access_token": "at-2", "refresh_token": "rt-2", "expires_in": 3600}).to_string(),
    );
    let session = setup.auth.refresh().await.expect("retry refreshes");
    assert_eq!(session.access_token, "at-2");
}

#[tokio::test]
async fn a_network_failure_during_refresh_is_transient() {
    let setup = setup(mock_config);
    sign_in(&setup).await;
    let dead = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = dead.local_addr().unwrap().port();
    drop(dead);
    let mut config = mock_config(&setup.mock);
    config.token_url = format!("http://127.0.0.1:{port}/token");
    setup.auth.register(config);

    let error = setup.auth.refresh().await.expect_err("dead endpoint");

    assert!(matches!(error, AuthError::Network(_)), "{error:?}");
    assert!(error.is_retryable());
    assert!(setup.auth.session.get_untracked().is_some());
    assert_eq!(
        setup.store.load("mock").unwrap().unwrap().access_token,
        "at-1"
    );
    assert_eq!(setup.auth.status.get_untracked(), AuthStatus::SignedIn);
}
