use keyring_core::Error as KeyringError;
use keyring_core::api::CredentialStoreApi;
use keyring_core::mock;
use nsh_auth::ProviderId;
use nsh_auth_keyring::nsh_auth::UserInfo;
use nsh_auth_keyring::{Backend, KeyringStore, MAX_FIELD_BYTES, Session, SessionStore};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

fn session(access_token: &str, refresh_token: Option<&str>, id_token: Option<&str>) -> Session {
    Session {
        provider: ProviderId::Google,
        access_token: access_token.to_owned(),
        refresh_token: refresh_token.map(str::to_owned),
        id_token: id_token.map(str::to_owned),
        expires_at: 1_767_258_000_000,
        scope: "openid email profile".to_owned(),
    }
}

fn mock_keyring() -> (KeyringStore, Arc<mock::Store>) {
    let store = mock::Store::new().expect("mock store");
    let keyring = KeyringStore::with_store("nsh-auth.test", store.clone()).expect("keyring store");
    (keyring, store)
}

fn temp_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("nsh-auth-keyring-{tag}-{}", std::process::id()))
}

struct NoDaemonStore;

impl CredentialStoreApi for NoDaemonStore {
    fn vendor(&self) -> String {
        "no-daemon".to_owned()
    }

    fn id(&self) -> String {
        "no-daemon".to_owned()
    }

    fn build(
        &self,
        _service: &str,
        _user: &str,
        _modifiers: Option<&HashMap<&str, &str>>,
    ) -> keyring_core::Result<keyring_core::Entry> {
        Err(KeyringError::NoStorageAccess(Box::new(
            std::io::Error::other("no secret service daemon"),
        )))
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

#[test]
fn mock_store_round_trips_each_field() {
    let (keyring, _) = mock_keyring();
    assert_eq!(keyring.load("google").unwrap(), None);

    keyring
        .save("google", &session("at-1", Some("rt-1"), Some("id-1")))
        .unwrap();
    assert_eq!(
        keyring.load("google").unwrap(),
        Some(session("at-1", Some("rt-1"), Some("id-1")))
    );

    keyring.save("mock", &session("m-at", None, None)).unwrap();
    assert_eq!(
        keyring.load("mock").unwrap(),
        Some(session("m-at", None, None))
    );
    assert_eq!(
        keyring.load("google").unwrap().unwrap().access_token,
        "at-1"
    );

    keyring
        .save("google", &session("at-2", None, None))
        .unwrap();
    assert_eq!(
        keyring.load("google").unwrap(),
        Some(session("at-2", None, None))
    );

    keyring.clear("google").unwrap();
    keyring.clear("mock").unwrap();
    assert_eq!(keyring.load("google").unwrap(), None);
    keyring.clear("google").unwrap();

    let error = keyring.save("", &session("at", None, None)).unwrap_err();
    assert!(
        format!("{error}").contains("key must not be empty"),
        "{error}"
    );
}

#[test]
fn a_value_over_the_windows_cap_is_split_and_read_back() {
    let (keyring, mock) = mock_keyring();
    let keyring = keyring.chunk_limit(MAX_FIELD_BYTES);
    let access = "a".repeat(MAX_FIELD_BYTES * 3 + 7);
    let id = "i".repeat(MAX_FIELD_BYTES + 1);
    let long = session(&access, Some("rt-1"), Some(&id));
    keyring.save("google", &long).unwrap();
    assert_eq!(keyring.load("google").unwrap(), Some(long));
    for entry in mock
        .search(&HashMap::from([("service", "nsh-auth.test"), ("user", "")]))
        .unwrap()
    {
        if let Ok(secret) = entry.get_secret() {
            assert!(secret.len() <= MAX_FIELD_BYTES, "{} bytes", secret.len());
        }
    }

    keyring
        .save("google", &session("at-2", None, None))
        .unwrap();
    assert_eq!(
        keyring.load("google").unwrap(),
        Some(session("at-2", None, None))
    );
    keyring.clear("google").unwrap();
    let left = mock
        .search(&HashMap::from([("service", "nsh-auth.test"), ("user", "")]))
        .unwrap()
        .iter()
        .filter(|entry| entry.get_secret().is_ok())
        .count();
    assert_eq!(left, 0, "no part of a long value is left behind");
}

#[test]
fn without_a_cap_a_long_token_is_one_credential() {
    let (keyring, mock) = mock_keyring();
    let access = "a".repeat(MAX_FIELD_BYTES + 1);
    keyring
        .save("google", &session(&access, None, None))
        .unwrap();
    if !cfg!(windows) {
        let entry = mock
            .build("nsh-auth.test", "google.access_token", None)
            .unwrap();
        assert_eq!(entry.get_secret().unwrap().len(), MAX_FIELD_BYTES + 1);
    }
    assert_eq!(
        keyring.load("google").unwrap().unwrap().access_token,
        access
    );
    keyring.clear("google").unwrap();
}

#[test]
fn the_0_5_0_layout_still_loads() {
    let (keyring, mock) = mock_keyring();
    let write = |user: &str, value: &str| {
        mock.build("nsh-auth.test", user, None)
            .unwrap()
            .set_secret(value.as_bytes())
            .unwrap();
    };
    write("google.access_token", "old-at");
    write("google.refresh_token", "old-rt");
    write(
        "google.meta",
        r#"{"provider":"google","expires_at":1767258000000,"scope":"openid email profile"}"#,
    );
    write("generic_oidc.access_token", "oidc-at");
    write(
        "generic_oidc.meta",
        r#"{"provider":"generic_oidc","expires_at":0,"scope":"openid"}"#,
    );

    assert_eq!(
        keyring.load("google").unwrap(),
        Some(session("old-at", Some("old-rt"), None))
    );
    assert_eq!(keyring.load_user("google").unwrap(), None);
    assert_eq!(
        keyring.load("generic_oidc").unwrap().unwrap().provider,
        ProviderId::GenericOidc
    );
}

#[test]
fn the_profile_is_stored_beside_the_tokens_and_cleared_with_them() {
    let (keyring, _) = mock_keyring();
    let user = UserInfo {
        sub: "u1".to_owned(),
        name: Some("Ada".to_owned()),
        email: None,
        email_verified: None,
        picture: None,
        raw: serde_json::json!({"sub": "u1"}),
    };
    keyring
        .save("google", &session("at-1", None, None))
        .unwrap();
    keyring.save_user("google", Some(&user)).unwrap();
    assert_eq!(keyring.load_user("google").unwrap(), Some(user));
    keyring.clear("google").unwrap();
    assert_eq!(keyring.load_user("google").unwrap(), None);
}

#[test]
fn meta_without_an_access_token_is_a_clear_error() {
    let (keyring, mock) = mock_keyring();
    keyring
        .save("google", &session("at-1", Some("rt-1"), None))
        .unwrap();

    mock.build("nsh-auth.test", "google.access_token", None)
        .unwrap()
        .delete_credential()
        .unwrap();

    let error = keyring.load("google").unwrap_err();
    let message = format!("{error}");
    assert!(message.contains("access_token"), "{message}");
    assert!(message.contains("clear the session"), "{message}");
    keyring.clear("google").unwrap();
}

#[test]
fn a_torn_overwrite_never_reads_as_a_mixed_session() {
    let (keyring, mock) = mock_keyring();
    keyring
        .save("google", &session("at-1", Some("rt-1"), Some("id-1")))
        .unwrap();

    let armed = mock
        .build("nsh-auth.test", "google.id_token", None)
        .unwrap();
    let cred: &mock::Cred = armed.as_any().downcast_ref().unwrap();
    cred.set_error(KeyringError::PlatformFailure(Box::new(
        std::io::Error::other("torn write"),
    )));

    let error = keyring
        .save("google", &session("at-2", Some("rt-2"), Some("id-2")))
        .unwrap_err();
    let message = format!("{error}");
    assert!(message.contains("google.id_token"), "{message}");

    assert_eq!(keyring.load("google").unwrap(), None);
    keyring.clear("google").unwrap();
}

#[test]
fn a_reachable_store_stays_on_the_keyring_and_leaves_no_probe() {
    let (keyring, mock) = mock_keyring();
    let dir = temp_dir("reachable");
    let probed =
        KeyringStore::with_store_and_fallback("nsh-auth.test", mock.clone(), &dir).unwrap();
    assert_eq!(probed.backend(), Backend::OsKeyring);
    let leftovers = mock
        .search(&HashMap::from([("service", "nsh-auth.test"), ("user", "")]))
        .unwrap();
    for entry in leftovers {
        assert!(
            matches!(entry.get_secret(), Err(KeyringError::NoEntry)),
            "construction leaves no secrets"
        );
    }
    probed.save("google", &session("at-1", None, None)).unwrap();
    assert_eq!(
        keyring.load("google").unwrap().unwrap().access_token,
        "at-1"
    );
    probed.clear("google").unwrap();
    assert_eq!(keyring.load("google").unwrap(), None);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn an_unreachable_store_falls_back_visibly_to_the_file() {
    let dir = temp_dir("fallback");
    let keyring =
        KeyringStore::with_store_and_fallback("nsh-auth.test", Arc::new(NoDaemonStore), &dir)
            .unwrap();

    assert_eq!(keyring.backend(), Backend::FileFallback);
    keyring
        .save("google", &session("at-1", Some("rt-1"), None))
        .unwrap();
    assert_eq!(
        keyring.load("google").unwrap(),
        Some(session("at-1", Some("rt-1"), None))
    );
    keyring.clear("google").unwrap();
    assert_eq!(keyring.load("google").unwrap(), None);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn without_a_secret_service_the_file_fallback_takes_over() {
    if std::env::var("NSH_AUTH_NO_SECRET_SERVICE").is_err() {
        eprintln!("skipping: CI sets NSH_AUTH_NO_SECRET_SERVICE where no daemon runs");
        return;
    }
    let dir = temp_dir("no-daemon");
    let keyring = KeyringStore::with_service_and_fallback("nsh-auth.test", &dir).unwrap();
    assert_eq!(keyring.backend(), Backend::FileFallback);
    keyring
        .save("google", &session("at-1", Some("rt-1"), None))
        .unwrap();
    assert_eq!(
        keyring.load("google").unwrap(),
        Some(session("at-1", Some("rt-1"), None))
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn a_probe_that_cannot_reach_the_daemon_falls_back() {
    let (_, mock) = mock_keyring();
    let dir = temp_dir("probe-connection");
    mock.build("nsh-auth.test", "keyring-probe", None)
        .unwrap()
        .as_any()
        .downcast_ref::<mock::Cred>()
        .unwrap()
        .set_error(KeyringError::PlatformFailure(Box::new(
            secret_service::Error::Zbus(zbus::Error::Failure("no such service".to_owned())),
        )));
    let keyring =
        KeyringStore::with_store_and_fallback("nsh-auth.test", mock.clone(), &dir).unwrap();
    assert_eq!(keyring.backend(), Backend::FileFallback);
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
#[test]
fn the_real_os_store_round_trips_a_long_session() {
    if std::env::var("NSH_AUTH_KEYRING_REAL").is_err() {
        eprintln!("skipping: set NSH_AUTH_KEYRING_REAL=1 to exercise the real OS store");
        return;
    }
    let service = format!("nsh-auth.keyring-test.{}", std::process::id());
    let keyring = KeyringStore::with_service(&service).unwrap();
    assert_eq!(keyring.backend(), Backend::OsKeyring);
    let long = session(&"a".repeat(MAX_FIELD_BYTES * 2 + 5), Some("rt-1"), None);
    keyring.save("google", &long).unwrap();
    let again = KeyringStore::with_service(&service).unwrap();
    assert_eq!(again.load("google").unwrap(), Some(long));
    keyring.clear("google").unwrap();
    assert_eq!(again.load("google").unwrap(), None);
}

#[cfg(target_os = "macos")]
struct KeychainCleanup {
    store: Arc<apple_native_keyring_store::keychain::Store>,
    service: String,
}

#[cfg(target_os = "macos")]
impl Drop for KeychainCleanup {
    fn drop(&mut self) {
        for field in ["access_token", "refresh_token", "id_token", "meta"] {
            if let Ok(entry) = self
                .store
                .build(&self.service, &format!("google.{field}"), None)
            {
                let _ = entry.delete_credential();
            }
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn real_keychain_round_trips_each_field_and_cleans_up() {
    if std::env::var("NSH_AUTH_KEYRING_REAL").is_err() {
        eprintln!("skipping: set NSH_AUTH_KEYRING_REAL=1 to exercise the real Keychain");
        return;
    }
    let service = format!("nsh-auth.keyring-test.{}", std::process::id());
    let native = apple_native_keyring_store::keychain::Store::new().expect("login keychain");
    let _cleanup = KeychainCleanup {
        store: native.clone(),
        service: service.clone(),
    };
    let keyring = KeyringStore::with_store(&service, native.clone()).unwrap();
    assert_eq!(keyring.service(), service);

    keyring
        .save("google", &session("at-1", Some("rt-1"), Some("id-1")))
        .unwrap();
    assert_eq!(
        keyring.load("google").unwrap(),
        Some(session("at-1", Some("rt-1"), Some("id-1")))
    );
    keyring
        .save("google", &session("at-2", None, None))
        .unwrap();
    assert_eq!(
        keyring.load("google").unwrap(),
        Some(session("at-2", None, None))
    );

    let long = session(&"a".repeat(MAX_FIELD_BYTES * 2), None, None);
    keyring.save("google", &long).unwrap();
    assert_eq!(keyring.load("google").unwrap(), Some(long));

    keyring.clear("google").unwrap();
    assert_eq!(keyring.load("google").unwrap(), None);
    let leftovers = native
        .search(&HashMap::from([("service", service.as_str())]))
        .unwrap();
    assert!(leftovers.is_empty(), "every test entry is removed");
}
