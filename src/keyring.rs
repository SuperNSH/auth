use crate::error::AuthError;
use crate::provider::ProviderId;
use crate::session::{Session, UserInfo};
use crate::store::{JsonFileStore, SessionStore};
use crate::vault::{Vault, platform_store, unreachable_store};
use keyring_core::{CredentialStore, Error as KeyringError};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;

pub const DEFAULT_SERVICE: &str = "nsh-auth";

pub const MAX_FIELD_BYTES: usize = crate::vault::WINDOWS_BLOB_BYTES;

const PROBE_USER: &str = "keyring-probe";

const FIELD_ACCESS: &str = "access_token";
const FIELD_REFRESH: &str = "refresh_token";
const FIELD_ID: &str = "id_token";
const FIELD_META: &str = "meta";
const FIELD_USER: &str = "user";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    OsKeyring,
    FileFallback,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SessionMeta {
    provider: ProviderId,
    expires_at: i64,
    scope: String,
}

#[derive(Debug)]
pub struct KeyringStore {
    service: String,
    vault: Option<Vault>,
    fallback: Option<JsonFileStore>,
}

impl KeyringStore {
    pub fn new() -> Result<Self, AuthError> {
        Self::with_service(DEFAULT_SERVICE)
    }

    pub fn with_service(service: &str) -> Result<Self, AuthError> {
        Self::build(service, platform_store()?, None)
    }

    pub fn with_fallback(dir: impl Into<PathBuf>) -> Result<Self, AuthError> {
        Self::with_service_and_fallback(DEFAULT_SERVICE, dir)
    }

    pub fn with_service_and_fallback(
        service: &str,
        dir: impl Into<PathBuf>,
    ) -> Result<Self, AuthError> {
        let file = JsonFileStore::new(dir)?;
        match platform_store() {
            Ok(store) => Self::build(service, store, Some(file)),
            Err(_) => Ok(Self {
                service: service.to_owned(),
                vault: None,
                fallback: Some(file),
            }),
        }
    }

    pub fn with_store(service: &str, store: Arc<CredentialStore>) -> Result<Self, AuthError> {
        Self::build(service, store, None)
    }

    pub fn with_store_and_fallback(
        service: &str,
        store: Arc<CredentialStore>,
        dir: impl Into<PathBuf>,
    ) -> Result<Self, AuthError> {
        let file = JsonFileStore::new(dir)?;
        Self::build(service, store, Some(file))
    }

    fn build(
        service: &str,
        store: Arc<CredentialStore>,
        fallback: Option<JsonFileStore>,
    ) -> Result<Self, AuthError> {
        let vault = Vault::new(store, service)?;
        let reachable = fallback.is_none() || probe(&vault, service)?;
        Ok(Self {
            service: service.to_owned(),
            vault: reachable.then_some(vault),
            fallback,
        })
    }

    pub fn chunk_limit(mut self, bytes: usize) -> Self {
        self.vault = self.vault.map(|vault| vault.chunk_limit(bytes));
        self
    }

    pub fn backend(&self) -> Backend {
        match self.vault {
            Some(_) => Backend::OsKeyring,
            None => Backend::FileFallback,
        }
    }

    pub fn service(&self) -> &str {
        &self.service
    }

    fn target(&self) -> Result<Target<'_>, AuthError> {
        match (&self.vault, &self.fallback) {
            (Some(vault), _) => Ok(Target::Keyring(vault)),
            (None, Some(file)) => Ok(Target::File(file)),
            (None, None) => Err(AuthError::StoreError("no session store".to_owned())),
        }
    }
}

enum Target<'a> {
    Keyring(&'a Vault),
    File(&'a JsonFileStore),
}

fn probe(vault: &Vault, service: &str) -> Result<bool, AuthError> {
    let failed = |error: KeyringError| {
        if unreachable_store(&error) {
            Ok(false)
        } else {
            Err(AuthError::StoreError(format!(
                "{service}.{PROBE_USER}: {error}"
            )))
        }
    };
    let entry = match vault.entry(PROBE_USER) {
        Ok(entry) => entry,
        Err(error) => return failed(error),
    };
    if let Err(error) = entry.set_secret(b"probe") {
        return failed(error);
    }
    match entry.delete_credential() {
        Ok(()) | Err(KeyringError::NoEntry) => Ok(true),
        Err(error) => failed(error),
    }
}

fn field(key: &str, name: &str) -> String {
    format!("{key}.{name}")
}

fn check_key(key: &str) -> Result<(), AuthError> {
    if key.is_empty() {
        return Err(AuthError::StoreError(
            "session key must not be empty".to_owned(),
        ));
    }
    Ok(())
}

fn utf8(name: &str, bytes: Vec<u8>) -> Result<String, AuthError> {
    String::from_utf8(bytes)
        .map_err(|_| AuthError::StoreError(format!("{name}: stored bytes are not valid UTF-8")))
}

fn optional(vault: &Vault, name: &str) -> Result<Option<String>, AuthError> {
    vault.get(name)?.map(|bytes| utf8(name, bytes)).transpose()
}

fn set_or_clear(vault: &Vault, name: &str, value: Option<&str>) -> Result<(), AuthError> {
    match value {
        Some(value) => vault.set(name, value.as_bytes()),
        None => vault.delete(name),
    }
}

impl SessionStore for KeyringStore {
    fn save(&self, key: &str, session: &Session) -> Result<(), AuthError> {
        check_key(key)?;
        let vault = match self.target()? {
            Target::File(file) => return file.save(key, session),
            Target::Keyring(vault) => vault,
        };
        let meta = serde_json::to_vec(&SessionMeta {
            provider: session.provider,
            expires_at: session.expires_at,
            scope: session.scope.clone(),
        })
        .map_err(|e| AuthError::StoreError(format!("session meta serialization: {e}")))?;
        vault.delete(&field(key, FIELD_META))?;
        vault.set(&field(key, FIELD_ACCESS), session.access_token.as_bytes())?;
        set_or_clear(
            vault,
            &field(key, FIELD_REFRESH),
            session.refresh_token.as_deref(),
        )?;
        set_or_clear(vault, &field(key, FIELD_ID), session.id_token.as_deref())?;
        vault.set(&field(key, FIELD_META), &meta)
    }

    fn load(&self, key: &str) -> Result<Option<Session>, AuthError> {
        check_key(key)?;
        let vault = match self.target()? {
            Target::File(file) => return file.load(key),
            Target::Keyring(vault) => vault,
        };
        let meta_field = field(key, FIELD_META);
        let Some(meta) = vault.get(&meta_field)? else {
            return Ok(None);
        };
        let meta: SessionMeta = serde_json::from_slice(&meta).map_err(|e| {
            AuthError::StoreError(format!("{meta_field}: session meta is not valid JSON: {e}"))
        })?;
        let access_field = field(key, FIELD_ACCESS);
        let Some(access) = optional(vault, &access_field)? else {
            return Err(AuthError::StoreError(format!(
                "{access_field}: the keyring holds session meta but no access token; \
                 clear the session and sign in again"
            )));
        };
        Ok(Some(Session {
            provider: meta.provider,
            access_token: access,
            refresh_token: optional(vault, &field(key, FIELD_REFRESH))?,
            id_token: optional(vault, &field(key, FIELD_ID))?,
            expires_at: meta.expires_at,
            scope: meta.scope,
        }))
    }

    fn clear(&self, key: &str) -> Result<(), AuthError> {
        check_key(key)?;
        let vault = match self.target()? {
            Target::File(file) => return file.clear(key),
            Target::Keyring(vault) => vault,
        };
        for name in [
            FIELD_ACCESS,
            FIELD_REFRESH,
            FIELD_ID,
            FIELD_META,
            FIELD_USER,
        ] {
            vault.delete(&field(key, name))?;
        }
        Ok(())
    }

    fn save_user(&self, key: &str, user: Option<&UserInfo>) -> Result<(), AuthError> {
        check_key(key)?;
        let vault = match self.target()? {
            Target::File(file) => return file.save_user(key, user),
            Target::Keyring(vault) => vault,
        };
        let name = field(key, FIELD_USER);
        match user {
            Some(user) => {
                let json = serde_json::to_vec(user)
                    .map_err(|e| AuthError::StoreError(format!("user serialization: {e}")))?;
                vault.set(&name, &json)
            }
            None => vault.delete(&name),
        }
    }

    fn load_user(&self, key: &str) -> Result<Option<UserInfo>, AuthError> {
        check_key(key)?;
        let vault = match self.target()? {
            Target::File(file) => return file.load_user(key),
            Target::Keyring(vault) => vault,
        };
        Ok(vault
            .get(&field(key, FIELD_USER))?
            .and_then(|bytes| serde_json::from_slice(&bytes).ok()))
    }
}
