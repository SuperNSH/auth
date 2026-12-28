use crate::error::AuthError;
use keyring_core::{CredentialStore, Entry, Error as KeyringError};
use rand::{RngCore, rngs::OsRng};
use std::sync::Arc;

pub(crate) const WINDOWS_BLOB_BYTES: usize = 2560;

const HEADER: &[u8] = b"\0nsh-auth:chunks:";
const MAX_CHUNKS: usize = 256;

#[derive(Debug, Clone)]
pub(crate) struct Vault {
    store: Arc<CredentialStore>,
    service: String,
    chunk: Option<usize>,
}

struct Chunks {
    generation: String,
    count: usize,
}

fn parse_header(bytes: &[u8]) -> Option<Chunks> {
    let rest = std::str::from_utf8(bytes.strip_prefix(HEADER)?).ok()?;
    let (generation, count) = rest.split_once(':')?;
    let count: usize = count.parse().ok().filter(|count| *count <= MAX_CHUNKS)?;
    Some(Chunks {
        generation: generation.to_owned(),
        count,
    })
}

fn part(user: &str, chunks: &Chunks, index: usize) -> String {
    format!("{user}.{}.{index}", chunks.generation)
}

impl Vault {
    pub(crate) fn new(store: Arc<CredentialStore>, service: &str) -> Result<Self, AuthError> {
        if service.is_empty() {
            return Err(AuthError::StoreError(
                "keyring service must not be empty: the Keychain treats an empty service as a wildcard match".to_owned(),
            ));
        }
        Ok(Self {
            store,
            service: service.to_owned(),
            chunk: cfg!(windows).then_some(WINDOWS_BLOB_BYTES),
        })
    }

    pub(crate) fn chunk_limit(mut self, bytes: usize) -> Self {
        self.chunk = Some(bytes.max(1));
        self
    }

    pub(crate) fn entry(&self, user: &str) -> Result<Entry, KeyringError> {
        self.store.build(&self.service, user, None)
    }

    fn raw(&self, user: &str) -> Result<Option<Vec<u8>>, KeyringError> {
        match self.entry(user)?.get_secret() {
            Ok(bytes) => Ok(Some(bytes)),
            Err(KeyringError::NoEntry) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn remove(&self, user: &str) -> Result<(), KeyringError> {
        match self.entry(user)?.delete_credential() {
            Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn error(&self, user: &str, error: KeyringError) -> AuthError {
        let hint = if matches!(error, KeyringError::NoStorageAccess(_)) {
            " (the OS store is unreachable: on Linux this means no Secret Service daemon; \
             KeyringStore::with_fallback arms the documented file fallback)"
        } else {
            ""
        };
        AuthError::StoreError(format!("{}.{user}: {error}{hint}", self.service))
    }

    fn chunks_of(&self, user: &str) -> Result<Option<Chunks>, AuthError> {
        Ok(self
            .raw(user)
            .map_err(|e| self.error(user, e))?
            .as_deref()
            .and_then(parse_header))
    }

    fn remove_chunks(&self, user: &str, chunks: &Chunks) -> Result<(), AuthError> {
        for index in 0..chunks.count {
            let name = part(user, chunks, index);
            self.remove(&name).map_err(|e| self.error(&name, e))?;
        }
        Ok(())
    }

    pub(crate) fn get(&self, user: &str) -> Result<Option<Vec<u8>>, AuthError> {
        let Some(bytes) = self.raw(user).map_err(|e| self.error(user, e))? else {
            return Ok(None);
        };
        let Some(chunks) = parse_header(&bytes) else {
            return Ok(Some(bytes));
        };
        let mut value = Vec::new();
        for index in 0..chunks.count {
            let name = part(user, &chunks, index);
            let bytes = self
                .raw(&name)
                .map_err(|e| self.error(&name, e))?
                .ok_or_else(|| {
                    AuthError::StoreError(format!(
                        "{}.{name}: a part of a long value is missing; clear the session and sign in again",
                        self.service
                    ))
                })?;
            value.extend_from_slice(&bytes);
        }
        Ok(Some(value))
    }

    pub(crate) fn set(&self, user: &str, value: &[u8]) -> Result<(), AuthError> {
        let previous = self.chunks_of(user)?;
        let write = |name: &str, bytes: &[u8]| {
            self.entry(name)
                .and_then(|entry| entry.set_secret(bytes))
                .map_err(|e| self.error(name, e))
        };
        match self.chunk.filter(|limit| value.len() > *limit) {
            Some(limit) => {
                let chunks = Chunks {
                    generation: format!("{:08x}", OsRng.next_u32()),
                    count: value.len().div_ceil(limit),
                };
                if chunks.count > MAX_CHUNKS {
                    return Err(AuthError::StoreError(format!(
                        "{}.{user}: the value is too long to store",
                        self.service
                    )));
                }
                for (index, bytes) in value.chunks(limit).enumerate() {
                    write(&part(user, &chunks, index), bytes)?;
                }
                let mut header = HEADER.to_vec();
                header.extend_from_slice(
                    format!("{}:{}", chunks.generation, chunks.count).as_bytes(),
                );
                write(user, &header)?;
            }
            None => write(user, value)?,
        }
        match previous {
            Some(previous) => self.remove_chunks(user, &previous),
            None => Ok(()),
        }
    }

    pub(crate) fn delete(&self, user: &str) -> Result<(), AuthError> {
        if let Some(chunks) = self.chunks_of(user)? {
            self.remove_chunks(user, &chunks)?;
        }
        self.remove(user).map_err(|e| self.error(user, e))
    }
}

pub(crate) fn unreachable_store(error: &KeyringError) -> bool {
    match error {
        KeyringError::NoStorageAccess(_) => true,
        #[cfg(target_os = "linux")]
        KeyringError::PlatformFailure(source) => matches!(
            source.downcast_ref::<secret_service::Error>(),
            Some(
                secret_service::Error::Zbus(_)
                    | secret_service::Error::ZbusFdo(_)
                    | secret_service::Error::Unavailable
                    | secret_service::Error::PromptDisconnected
            )
        ),
        _ => false,
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn platform_store() -> Result<Arc<CredentialStore>, AuthError> {
    let store = apple_native_keyring_store::keychain::Store::new()
        .map_err(|e| AuthError::StoreError(format!("macOS keychain store: {e}")))?;
    Ok(store)
}

#[cfg(target_os = "ios")]
pub(crate) fn platform_store() -> Result<Arc<CredentialStore>, AuthError> {
    let store = apple_native_keyring_store::protected::Store::new()
        .map_err(|e| AuthError::StoreError(format!("iOS keychain store: {e}")))?;
    Ok(store)
}

#[cfg(target_os = "android")]
pub(crate) fn platform_store() -> Result<Arc<CredentialStore>, AuthError> {
    let store = android_native_keyring_store::Store::new()
        .map_err(|e| AuthError::StoreError(format!("Android keystore store: {e}")))?;
    Ok(store)
}

#[cfg(target_os = "windows")]
pub(crate) fn platform_store() -> Result<Arc<CredentialStore>, AuthError> {
    let store = windows_native_keyring_store::Store::new()
        .map_err(|e| AuthError::StoreError(format!("windows credential store: {e}")))?;
    Ok(store)
}

#[cfg(target_os = "linux")]
pub(crate) fn platform_store() -> Result<Arc<CredentialStore>, AuthError> {
    let store = zbus_secret_service_keyring_store::Store::new()
        .map_err(|e| AuthError::StoreError(format!("secret service store: {e}")))?;
    Ok(store)
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "android",
    target_os = "windows",
    target_os = "linux"
)))]
pub(crate) fn platform_store() -> Result<Arc<CredentialStore>, AuthError> {
    Err(AuthError::StoreError(
        "no OS keyring backend on this platform".to_owned(),
    ))
}
