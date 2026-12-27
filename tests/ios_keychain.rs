#![cfg(target_os = "ios")]

use nsh_auth::{Backend, KeyringStore, ProviderId, Session, SessionStore};

#[test]
fn a_session_round_trips_through_the_ios_keychain() {
    let service = format!("nsh-auth.ios-test.{}", std::process::id());
    let store = KeyringStore::with_service(&service).expect("keychain");
    assert_eq!(store.backend(), Backend::OsKeyring);
    let session = Session {
        provider: ProviderId::Google,
        access_token: "a".repeat(6000),
        refresh_token: Some("rt-1".to_owned()),
        id_token: None,
        expires_at: 1,
        scope: "openid".to_owned(),
    };
    store.save("google", &session).expect("save");
    let again = KeyringStore::with_service(&service).expect("keychain");
    assert_eq!(again.load("google").expect("load"), Some(session));
    store.clear("google").expect("clear");
    assert_eq!(again.load("google").expect("load"), None);
}
