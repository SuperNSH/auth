use crate::error::AuthError;
use crate::session::{Session, UserInfo};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

pub trait SessionStore: Send + Sync + 'static {
    fn save(&self, key: &str, session: &Session) -> Result<(), AuthError>;
    fn load(&self, key: &str) -> Result<Option<Session>, AuthError>;
    fn clear(&self, key: &str) -> Result<(), AuthError>;

    fn save_user(&self, _key: &str, _user: Option<&UserInfo>) -> Result<(), AuthError> {
        Ok(())
    }

    fn load_user(&self, _key: &str) -> Result<Option<UserInfo>, AuthError> {
        Ok(None)
    }
}

#[derive(Debug, Default)]
pub struct MemoryStore {
    sessions: Mutex<HashMap<String, Session>>,
    users: Mutex<HashMap<String, UserInfo>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl SessionStore for MemoryStore {
    fn save(&self, key: &str, session: &Session) -> Result<(), AuthError> {
        lock(&self.sessions).insert(key.to_owned(), session.clone());
        Ok(())
    }

    fn load(&self, key: &str) -> Result<Option<Session>, AuthError> {
        Ok(lock(&self.sessions).get(key).cloned())
    }

    fn clear(&self, key: &str) -> Result<(), AuthError> {
        lock(&self.sessions).remove(key);
        lock(&self.users).remove(key);
        Ok(())
    }

    fn save_user(&self, key: &str, user: Option<&UserInfo>) -> Result<(), AuthError> {
        match user {
            Some(user) => lock(&self.users).insert(key.to_owned(), user.clone()),
            None => lock(&self.users).remove(key),
        };
        Ok(())
    }

    fn load_user(&self, key: &str) -> Result<Option<UserInfo>, AuthError> {
        Ok(lock(&self.users).get(key).cloned())
    }
}

#[derive(Debug, Clone)]
pub struct JsonFileStore {
    dir: PathBuf,
}

impl JsonFileStore {
    pub fn new(dir: impl Into<PathBuf>) -> Result<Self, AuthError> {
        let dir = dir.into();
        fs::create_dir_all(&dir)
            .map_err(|e| AuthError::StoreError(format!("{}: {e}", dir.display())))?;
        Ok(Self { dir })
    }

    fn path(&self, key: &str) -> PathBuf {
        self.dir.join(format!("{key}.json"))
    }

    fn user_path(&self, key: &str) -> PathBuf {
        self.dir.join(format!("{key}.user.json"))
    }
}

fn remove(path: PathBuf) -> Result<(), AuthError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(AuthError::StoreError(e.to_string())),
    }
}

impl SessionStore for JsonFileStore {
    fn save(&self, key: &str, session: &Session) -> Result<(), AuthError> {
        let path = self.path(key);
        let json = serde_json::to_string(session)
            .map_err(|e| AuthError::StoreError(format!("session serialization: {e}")))?;
        write_owner_only(&path, json.as_bytes())?;
        Ok(())
    }

    fn load(&self, key: &str) -> Result<Option<Session>, AuthError> {
        let path = self.path(key);
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| AuthError::StoreError(format!("{}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(AuthError::StoreError(format!("{}: {e}", path.display()))),
        }
    }

    fn clear(&self, key: &str) -> Result<(), AuthError> {
        remove(self.user_path(key))?;
        remove(self.path(key))
    }

    fn save_user(&self, key: &str, user: Option<&UserInfo>) -> Result<(), AuthError> {
        let Some(user) = user else {
            return remove(self.user_path(key));
        };
        let json = serde_json::to_string(user)
            .map_err(|e| AuthError::StoreError(format!("user serialization: {e}")))?;
        write_owner_only(&self.user_path(key), json.as_bytes())
    }

    fn load_user(&self, key: &str) -> Result<Option<UserInfo>, AuthError> {
        match fs::read(self.user_path(key)) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes).ok()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(AuthError::StoreError(e.to_string())),
        }
    }
}

#[cfg(unix)]
fn write_owner_only(path: &std::path::Path, bytes: &[u8]) -> Result<(), AuthError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::fs::PermissionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| AuthError::StoreError(format!("{}: {e}", path.display())))?;
    file.write_all(bytes)
        .map_err(|e| AuthError::StoreError(format!("{}: {e}", path.display())))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| AuthError::StoreError(format!("{}: {e}", path.display())))
}

#[cfg(not(unix))]
fn write_owner_only(path: &std::path::Path, bytes: &[u8]) -> Result<(), AuthError> {
    fs::write(path, bytes).map_err(|e| AuthError::StoreError(format!("{}: {e}", path.display())))
}
