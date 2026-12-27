use crate::error::AuthError;
use crate::launch::wait::{self, Cancel};
use crate::launch::{self, Launcher, PendingRedirect, PlatformLauncher};
use crate::provider::{DEFAULT_TIMEOUT_MS, ProviderId};
use nsh_core::prelude::*;
use std::cell::RefCell;
use std::time::Duration;

#[derive(JsObject, Clone, Debug)]
pub struct NativeSignInResult {
    pub id_token: String,
    pub authorization_code: Option<String>,
    pub name: Option<String>,
    pub email: Option<String>,
}

#[derive(Default)]
struct Attempt {
    redirect: Option<Box<dyn PendingRedirect>>,
    cancel: Cancel,
}

#[class]
pub struct NativeAuth {
    attempt: RefCell<Attempt>,
}

fn into_js(error: AuthError) -> JsError {
    JsError::Error(error.to_string()).with_code(error.code())
}

fn unavailable(message: impl std::fmt::Display) -> JsError {
    JsError::Error(message.to_string()).with_code("unavailable")
}

fn native_id(provider: &str) -> Result<ProviderId, JsError> {
    match provider {
        "google" => Ok(ProviderId::Google),
        "apple" => Ok(ProviderId::Apple),
        other => Err(JsError::Error(format!("{other} has no native sign-in"))),
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod storage {
    use super::{JsError, into_js, unavailable};
    use crate::launch::wait;
    use crate::vault::{Vault, platform_store, unreachable_store};

    fn service() -> String {
        match nsh_core::app_dirs::data_dir()
            .as_deref()
            .and_then(std::path::Path::file_name)
            .and_then(std::ffi::OsStr::to_str)
        {
            Some(app) => format!("nsh-auth.{app}"),
            None => "nsh-auth".to_owned(),
        }
    }

    fn vault() -> Result<Vault, JsError> {
        let store = platform_store().map_err(unavailable)?;
        Vault::new(store, &service()).map_err(into_js)
    }

    async fn run<T: Send + 'static>(
        work: impl FnOnce(Vault) -> Result<T, JsError> + Send + 'static,
    ) -> Result<T, JsError> {
        wait::off_thread(move || work(vault()?))
            .await
            .unwrap_or_else(|| Err(JsError::Error("the secure store call failed".to_owned())))
    }

    pub(super) async fn available() -> Result<bool, JsError> {
        let probe = run(|vault| {
            Ok(vault
                .entry("probe")
                .and_then(|entry| entry.get_secret())
                .err()
                .is_none_or(|error| !unreachable_store(&error)))
        })
        .await;
        Ok(probe.unwrap_or(false))
    }

    pub(super) async fn load(key: String) -> Result<Option<String>, JsError> {
        run(move |vault| {
            vault
                .get(&key)
                .map_err(into_js)?
                .map(|bytes| {
                    String::from_utf8(bytes)
                        .map_err(|_| JsError::Error("the stored value is not text".to_owned()))
                })
                .transpose()
        })
        .await
    }

    pub(super) async fn save(key: String, value: String) -> Result<(), JsError> {
        run(move |vault| vault.set(&key, value.as_bytes()).map_err(into_js)).await
    }

    pub(super) async fn clear(key: String) -> Result<(), JsError> {
        run(move |vault| vault.delete(&key).map_err(into_js)).await
    }
}

#[cfg(target_arch = "wasm32")]
mod storage {
    use super::{JsError, unavailable};

    const WEB: &str = "the browser has no secure store";

    pub(super) async fn available() -> Result<bool, JsError> {
        Ok(false)
    }

    pub(super) async fn load(_key: String) -> Result<Option<String>, JsError> {
        Err(unavailable(WEB))
    }

    pub(super) async fn save(_key: String, _value: String) -> Result<(), JsError> {
        Err(unavailable(WEB))
    }

    pub(super) async fn clear(_key: String) -> Result<(), JsError> {
        Err(unavailable(WEB))
    }
}

#[class]
impl NativeAuth {
    pub fn new() -> NativeAuth {
        NativeAuth {
            attempt: RefCell::new(Attempt::default()),
        }
    }

    pub fn platform(&self) -> String {
        launch::platform_name().to_owned()
    }

    pub fn has_native_sign_in(&self, provider: String) -> bool {
        native_id(&provider).is_ok_and(launch::native_provider)
    }

    pub fn prepare(&self, redirect_uri: String, ephemeral: bool) -> Result<String, JsError> {
        self.cancel();
        let redirect = PlatformLauncher
            .prepare(&redirect_uri, ephemeral)
            .map_err(into_js)?;
        let effective = redirect.redirect_uri();
        self.attempt.borrow_mut().redirect = Some(redirect);
        Ok(effective)
    }

    pub async fn open(
        this: Instance<Self>,
        url: String,
        state: String,
        timeout_ms: Option<f64>,
    ) -> Result<String, JsError> {
        let (redirect, cancel) = this.with(|native| {
            let mut attempt = native.attempt.borrow_mut();
            (attempt.redirect.take(), attempt.cancel.clone())
        });
        let Some(redirect) = redirect else {
            return Err(into_js(AuthError::AccessDenied));
        };
        let timeout = Duration::from_millis(match timeout_ms {
            Some(ms) if ms >= 1.0 => ms as u64,
            _ => DEFAULT_TIMEOUT_MS,
        });
        let cancelled = async {
            cancel.cancelled().await;
            Err(AuthError::AccessDenied)
        };
        let expired = async {
            wait::sleep(timeout).await;
            Err(AuthError::Timeout)
        };
        wait::race(cancelled, wait::race(redirect.open(url, state), expired))
            .await
            .map_err(into_js)
    }

    pub fn cancel(&self) {
        let previous = std::mem::take(&mut *self.attempt.borrow_mut());
        previous.cancel.cancel();
    }

    pub async fn sign_in_native(
        _this: Instance<Self>,
        provider: String,
        nonce: String,
        audience: Option<String>,
    ) -> Result<Option<NativeSignInResult>, JsError> {
        let provider = native_id(&provider)?;
        let credential = launch::native_sign_in(provider, &nonce, audience.as_deref())
            .await
            .map_err(into_js)?;
        Ok(credential.map(|c| NativeSignInResult {
            id_token: c.id_token,
            authorization_code: c.authorization_code,
            name: c.name,
            email: c.email,
        }))
    }

    pub async fn sign_out_native(_this: Instance<Self>, provider: String) -> Result<(), JsError> {
        launch::native_sign_out(native_id(&provider)?)
            .await
            .map_err(into_js)
    }

    pub async fn store_available(_this: Instance<Self>) -> Result<bool, JsError> {
        storage::available().await
    }

    pub async fn store_load(_this: Instance<Self>, key: String) -> Result<Option<String>, JsError> {
        storage::load(key).await
    }

    pub async fn store_save(
        _this: Instance<Self>,
        key: String,
        value: String,
    ) -> Result<(), JsError> {
        storage::save(key, value).await
    }

    pub async fn store_clear(_this: Instance<Self>, key: String) -> Result<(), JsError> {
        storage::clear(key).await
    }
}

#[native_module("nsh-auth/native")]
fn native(registry: &mut Registry) {
    registry.class::<NativeAuth>();
}
