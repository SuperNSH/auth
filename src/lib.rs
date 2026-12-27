mod callback;
mod clock;
mod discovery;
mod error;
mod flight;
mod http;
mod jwt;
#[cfg(not(target_arch = "wasm32"))]
mod keyring;
mod launch;
mod native;
mod pkce;
mod provider;
mod session;
mod store;
mod token;
#[cfg(not(target_arch = "wasm32"))]
mod vault;

pub use clock::{Clock, SystemClock};
pub use error::AuthError;
#[cfg(target_arch = "wasm32")]
pub use http::FetchHttp;
#[cfg(not(target_arch = "wasm32"))]
pub use http::ReqwestHttp;
pub use http::{BoxFuture, DefaultHttp, Http, HttpReply, REQUEST_TIMEOUT};
pub use jwt::{IdTokenChecks, claims};
#[cfg(not(target_arch = "wasm32"))]
pub use keyring::{Backend, DEFAULT_SERVICE, KeyringStore, MAX_FIELD_BYTES};
pub use launch::{LaunchFuture, Launcher, NativeCredential, PendingRedirect, PlatformLauncher};
pub use native::{NativeAuth, NativeSignInResult};
pub use provider::{AuthConfig, AuthorizeRequest, DEFAULT_TIMEOUT_MS, ProviderId, RedirectKind};
pub use session::{AuthStatus, EXPIRY_TOLERANCE_MS, Session, UserInfo};
pub use store::{JsonFileStore, MemoryStore, SessionStore};

use flight::{RefreshFlight, RefreshFut};
use launch::wait::{self, Cancel};
use nsh_core::prelude::*;
use provider::def;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use token::Transport;

struct PendingAuth {
    state: String,
    nonce: Option<String>,
    verifier: Option<String>,
    redirect_uri: String,
}

#[derive(Clone)]
struct Attempt {
    id: u64,
    cancel: Cancel,
    before: AuthStatus,
}

#[derive(Default)]
struct Writes {
    issued: AtomicU64,
    done: Mutex<HashMap<&'static str, u64>>,
}

impl Writes {
    fn next(&self) -> u64 {
        self.issued.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn apply(
        &self,
        key: &'static str,
        number: u64,
        work: impl FnOnce() -> Result<(), AuthError>,
    ) -> Result<(), AuthError> {
        let mut done = self
            .done
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let last = done.entry(key).or_insert(0);
        if *last > number {
            return Ok(());
        }
        *last = number;
        work()
    }
}

#[native_module("nsh-auth/native")]
fn register_native(registry: &mut Registry) {
    registry.class::<NativeAuth>();
}

pub struct Auth {
    pub session: Signal<Option<Session>>,
    pub user: Signal<Option<UserInfo>>,
    pub status: Signal<AuthStatus>,
    pub error: Signal<Option<AuthError>>,
    configs: Stored<HashMap<ProviderId, AuthConfig>>,
    pending: Stored<HashMap<ProviderId, PendingAuth>>,
    refresh_flight: Stored<Option<Arc<RefreshFlight>>>,
    attempt: Stored<Option<Attempt>>,
    store: Arc<dyn SessionStore>,
    clock: Arc<dyn Clock>,
    http: Arc<dyn Http>,
    launcher: Arc<dyn Launcher>,
    writes: Arc<Writes>,
    generation: AtomicU64,
}

fn superseded() -> AuthError {
    AuthError::Unknown("cancelled by a sign-out or a newer sign-in".to_owned())
}

fn sha256_hex(value: &str) -> String {
    Sha256::digest(value.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn apple_user(user: &mut UserInfo, posted: &str) {
    let Ok(posted) = serde_json::from_str::<serde_json::Value>(posted) else {
        return;
    };
    let name = ["firstName", "lastName"]
        .iter()
        .filter_map(|part| posted["name"][*part].as_str())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if user.name.is_none() && !name.is_empty() {
        user.name = Some(name);
    }
    if user.email.is_none() {
        user.email = posted["email"].as_str().map(str::to_owned);
    }
}

fn keep_known(mut fresh: UserInfo, known: Option<UserInfo>) -> UserInfo {
    if let Some(known) = known.filter(|known| known.sub == fresh.sub) {
        fresh.name = fresh.name.or(known.name);
        fresh.email = fresh.email.or(known.email);
    }
    fresh
}

impl Auth {
    pub fn new(
        config: AuthConfig,
        store: Arc<dyn SessionStore>,
        clock: Arc<dyn Clock>,
        http: Arc<dyn Http>,
    ) -> Self {
        let mut configs = HashMap::new();
        configs.insert(config.provider, config);
        Self {
            session: signal(None),
            user: signal(None),
            status: signal(AuthStatus::Idle),
            error: signal(None),
            configs: stored(configs),
            pending: stored(HashMap::new()),
            refresh_flight: stored(None),
            attempt: stored(None),
            store,
            clock,
            http,
            launcher: Arc::new(PlatformLauncher),
            writes: Arc::new(Writes::default()),
            generation: AtomicU64::new(0),
        }
    }

    pub fn with_launcher(mut self, launcher: Arc<dyn Launcher>) -> Self {
        self.launcher = launcher;
        self
    }

    pub fn register(&self, config: AuthConfig) {
        self.configs.with(|c| {
            c.insert(config.provider, config);
        });
    }

    pub fn status_code(&self) -> &'static str {
        let status = self.status.get();
        match status {
            AuthStatus::Idle | AuthStatus::SignedOut | AuthStatus::SignedIn
                if self.error.get().is_some() =>
            {
                "error"
            }
            other => other.code(),
        }
    }

    fn config_of(&self, provider: ProviderId) -> Result<AuthConfig, AuthError> {
        self.configs
            .with(|c| c.get(&provider).cloned())
            .ok_or_else(|| AuthError::Unknown(format!("{} is not configured", provider.as_str())))
    }

    pub async fn discover(&self, provider: ProviderId) -> Result<(), AuthError> {
        self.resolved(provider).await.map(|_| ())
    }

    async fn resolved(&self, provider: ProviderId) -> Result<AuthConfig, AuthError> {
        let config = self.config_of(provider)?;
        if !config.needs_discovery() {
            return Ok(config);
        }
        let resolved = discovery::discover(self.http.as_ref(), &config).await?;
        self.register(resolved.clone());
        Ok(resolved)
    }

    fn check_callback_origin(callback_url: &str, redirect_uri: &str) -> Result<(), AuthError> {
        let reject = |what: &str| {
            AuthError::Unknown(format!(
                "callback does not match the configured redirect_uri: {what}"
            ))
        };
        let parse = |url: &str| {
            url::Url::parse(url)
                .map_err(|e| AuthError::Unknown(format!("redirect URL is not a URL: {e}")))
        };
        let callback = parse(callback_url)?;
        let redirect = parse(redirect_uri)?;
        let loopback_host = |url: &url::Url| {
            matches!(url.host(), Some(url::Host::Ipv4(a)) if a.is_loopback())
                || matches!(url.host(), Some(url::Host::Ipv6(a)) if a.is_loopback())
                || (cfg!(target_arch = "wasm32")
                    && matches!(url.host(), Some(url::Host::Domain("localhost"))))
        };
        let same = match redirect.scheme() {
            "http" => {
                loopback_host(&redirect) && callback.scheme() == "http" && loopback_host(&callback)
            }
            "https" => {
                callback.scheme() == "https"
                    && callback.host() == redirect.host()
                    && callback.port_or_known_default() == redirect.port_or_known_default()
            }
            scheme => callback.scheme() == scheme,
        };
        if same {
            Ok(())
        } else {
            Err(reject("scheme or origin differs"))
        }
    }

    fn transport_of(&self, config: &AuthConfig) -> Transport {
        Transport {
            http: Arc::clone(&self.http),
            config: config.clone(),
        }
    }

    pub fn authorize_request(&self, provider: ProviderId) -> Result<AuthorizeRequest, AuthError> {
        let config = self.config_of(provider)?;
        self.authorize_with(&config).map(|(request, _)| request)
    }

    fn authorize_with(&self, config: &AuthConfig) -> Result<(AuthorizeRequest, String), AuthError> {
        let provider = config.provider;
        let def = def(provider);
        let relayed = config.return_uri.is_some();
        let nonce = config.use_nonce.then(pkce::random_token);
        let verifier = (config.use_pkce || relayed).then(pkce::code_verifier);
        let mut state = pkce::random_token();
        if let Some(verifier) = verifier.as_deref().filter(|_| relayed) {
            state = format!("{state}.{}", pkce::code_challenge(verifier));
        }
        let mut url = url::Url::parse(&config.auth_url)
            .map_err(|e| AuthError::Unknown(format!("authorize URL is not a URL: {e}")))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("response_type", "code");
            pairs.append_pair("client_id", &config.client_id);
            pairs.append_pair("redirect_uri", &config.redirect_uri);
            if !config.scopes.is_empty() {
                pairs.append_pair("scope", &config.scopes.join(def.scope_separator));
            }
            pairs.append_pair("state", &state);
            if let Some(nonce) = &nonce {
                pairs.append_pair("nonce", nonce);
            }
            if let Some(verifier) = verifier.as_deref().filter(|_| config.use_pkce) {
                pairs.append_pair("code_challenge", &pkce::code_challenge(verifier));
                pairs.append_pair("code_challenge_method", "S256");
            }
            for (key, value) in def.authorize_extras {
                pairs.append_pair(key, value);
            }
        }
        let redirect = RedirectKind::of(&config.redirect_uri)?;
        self.pending.with(|p| {
            p.insert(
                provider,
                PendingAuth {
                    state: state.clone(),
                    nonce,
                    verifier,
                    redirect_uri: config.redirect_uri.clone(),
                },
            );
        });
        Ok((
            AuthorizeRequest {
                url: url.to_string(),
                redirect,
            },
            state,
        ))
    }

    fn begin_attempt(&self) -> Attempt {
        let id = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let previous = self.attempt.with(Option::take);
        let before = match &previous {
            Some(previous) => previous.before,
            None => match self.status.get_untracked() {
                AuthStatus::Refreshing => AuthStatus::SignedIn,
                status => status,
            },
        };
        let attempt = Attempt {
            id,
            cancel: Cancel::default(),
            before,
        };
        let mine = attempt.clone();
        self.attempt.with(|a| *a = Some(mine));
        if let Some(previous) = previous {
            previous.cancel.cancel();
        }
        self.error.set(None);
        self.status.set(AuthStatus::Authorizing);
        attempt
    }

    async fn run_attempt(
        &self,
        attempt: Attempt,
        timeout: std::time::Duration,
        work: impl Future<Output = Result<Session, AuthError>>,
    ) -> Result<Session, AuthError> {
        let cancelled = async {
            attempt.cancel.cancelled().await;
            Err(AuthError::AccessDenied)
        };
        let expired = async {
            wait::sleep(timeout).await;
            Err(AuthError::Timeout)
        };
        let result = wait::race(cancelled, wait::race(work, expired)).await;
        let current = self
            .attempt
            .with(|a| a.as_ref().is_some_and(|a| a.id == attempt.id));
        if !current {
            return match result {
                Err(AuthError::AccessDenied) if attempt.cancel.is_cancelled() => Err(superseded()),
                other => other,
            };
        }
        self.attempt.with(|a| *a = None);
        if let Err(error) = &result {
            self.status.set(attempt.before);
            if *error != AuthError::AccessDenied {
                self.error.set(Some(error.clone()));
            }
        }
        result
    }

    pub fn cancel(&self) {
        let cancel = self.attempt.with(|a| a.as_ref().map(|a| a.cancel.clone()));
        if let Some(cancel) = cancel {
            cancel.cancel();
        }
    }

    pub async fn sign_in(&self, provider: ProviderId) -> Result<Session, AuthError> {
        let timeout = self.config_of(provider)?.timeout();
        let attempt = self.begin_attempt();
        let work = async {
            let config = self.resolved(provider).await?;
            if let Some(session) = self.native_leg(&config).await? {
                return Ok(session);
            }
            self.browser_leg(config).await
        };
        self.run_attempt(attempt, timeout, work).await
    }

    pub async fn sign_in_native(&self, provider: ProviderId) -> Result<Session, AuthError> {
        let timeout = self.config_of(provider)?.timeout();
        let attempt = self.begin_attempt();
        let work = async {
            let config = self.resolved(provider).await?;
            self.native_leg(&config).await?.ok_or(AuthError::NoLauncher)
        };
        self.run_attempt(attempt, timeout, work).await
    }

    async fn browser_leg(&self, mut config: AuthConfig) -> Result<Session, AuthError> {
        if config.client_id.is_empty() {
            return Err(AuthError::Unknown(format!(
                "{} has no client_id",
                config.provider.as_str()
            )));
        }
        let target = config
            .return_uri
            .clone()
            .unwrap_or_else(|| config.redirect_uri.clone());
        let redirect = self.launcher.prepare(&target, config.ephemeral)?;
        if config.return_uri.is_none() {
            config.redirect_uri = redirect.redirect_uri();
        }
        let (request, state) = self.authorize_with(&config)?;
        let callback = redirect.open(request.url, state).await?;
        self.complete(config.provider, &callback).await
    }

    async fn native_leg(&self, config: &AuthConfig) -> Result<Option<Session>, AuthError> {
        let provider = config.provider;
        let Some(audience) = config
            .native_audience
            .as_deref()
            .filter(|_| launch::native_provider(provider))
        else {
            return Ok(None);
        };
        let nonce = pkce::random_token();
        let Some(credential) = launch::native_sign_in(provider, &nonce, Some(audience)).await?
        else {
            return Ok(None);
        };
        let generation = self.generation.load(Ordering::SeqCst);
        self.status.set(AuthStatus::SigningIn);
        let jwks = self.transport_of(config).jwks().await?;
        let expected = match provider {
            ProviderId::Apple => sha256_hex(&nonce),
            _ => nonce,
        };
        let claims = jwt::verify(
            &credential.id_token,
            &jwks,
            &jwt::IdTokenChecks {
                nonce: Some(&expected),
                issuer: config.issuer.as_deref(),
                audience,
                now_ms: self.clock.now_ms(),
            },
        )?;
        let expires_at = claims
            .get("exp")
            .and_then(serde_json::Value::as_i64)
            .map(|exp| exp * 1000)
            .ok_or_else(|| AuthError::Unknown("the id token has no exp".to_owned()))?;
        let mut user = UserInfo::from_claims(&claims);
        user.name = user.name.or(credential.name);
        user.email = user.email.or(credential.email);
        let session = Session {
            provider,
            access_token: credential.id_token.clone(),
            refresh_token: None,
            id_token: Some(credential.id_token),
            expires_at,
            scope: def(provider).scopes.join(def(provider).scope_separator),
        };
        self.adopt(generation, session, Some(user)).await.map(Some)
    }

    async fn adopt(
        &self,
        generation: u64,
        session: Session,
        user: Option<UserInfo>,
    ) -> Result<Session, AuthError> {
        if self.generation.load(Ordering::SeqCst) != generation {
            return Err(superseded());
        }
        let key = session.provider.storage_key();
        let known = self.load_stored(session.provider).await.ok().flatten();
        let user = user.map(|user| keep_known(user, known.and_then(|(_, user)| user)));
        if self.generation.load(Ordering::SeqCst) != generation {
            return Err(superseded());
        }
        self.persist(key, session.clone(), user.clone()).await?;
        if self.generation.load(Ordering::SeqCst) != generation {
            return Err(superseded());
        }
        self.publish(Some(session.clone()), user, AuthStatus::SignedIn);
        Ok(session)
    }

    async fn persist(
        &self,
        key: &'static str,
        session: Session,
        user: Option<UserInfo>,
    ) -> Result<(), AuthError> {
        let store = Arc::clone(&self.store);
        let writes = Arc::clone(&self.writes);
        let number = writes.next();
        wait::off_thread(move || {
            writes.apply(key, number, || {
                store.save(key, &session)?;
                store.save_user(key, user.as_ref())
            })
        })
        .await
        .unwrap_or_else(|| Err(AuthError::StoreError("the store call failed".to_owned())))
    }

    async fn forget(&self, key: &'static str) -> Result<(), AuthError> {
        let store = Arc::clone(&self.store);
        let writes = Arc::clone(&self.writes);
        let number = writes.next();
        wait::off_thread(move || writes.apply(key, number, || store.clear(key)))
            .await
            .unwrap_or_else(|| Err(AuthError::StoreError("the store call failed".to_owned())))
    }

    async fn load_stored(
        &self,
        provider: ProviderId,
    ) -> Result<Option<(Session, Option<UserInfo>)>, AuthError> {
        let store = Arc::clone(&self.store);
        let key = provider.storage_key();
        wait::off_thread(move || {
            let Some(session) = store.load(key)? else {
                return Ok(None);
            };
            let user = store.load_user(key).ok().flatten();
            Ok(Some((session, user)))
        })
        .await
        .unwrap_or_else(|| Err(AuthError::StoreError("the store call failed".to_owned())))
    }

    pub async fn complete(
        &self,
        provider: ProviderId,
        callback_url: &str,
    ) -> Result<Session, AuthError> {
        let config = self.config_of(provider)?;
        let callback = callback::parse(callback_url)?;
        let expected = config.return_uri.as_deref().unwrap_or(&config.redirect_uri);
        Self::check_callback_origin(callback_url, expected)?;
        let pending = self.pending.with(|p| {
            let matches = p
                .get(&provider)
                .is_some_and(|p| callback.state.as_deref() == Some(p.state.as_str()));
            matches.then(|| p.remove(&provider)).flatten()
        });
        let Some(pending) = pending else {
            return Err(AuthError::StateMismatch);
        };
        if let Some(error) = callback.error {
            let failure = match error.as_str() {
                "access_denied" | "user_cancelled_authorize" => AuthError::AccessDenied,
                "expired_token" | "expired_code" | "authorization_expired" => {
                    AuthError::ExpiredCode
                }
                other => AuthError::Unknown(format!(
                    "{other}: {}",
                    callback.error_description.unwrap_or_default()
                )),
            };
            self.error.set(Some(failure.clone()));
            return Err(failure);
        }
        let Some(code) = callback.code else {
            return Err(AuthError::Unknown(
                "callback carries neither code nor error".to_owned(),
            ));
        };

        let was = self.status.get_untracked();
        self.status.set(AuthStatus::SigningIn);
        let posted_user = callback.user.filter(|_| provider == ProviderId::Apple);
        match self
            .finish_sign_in(&config, &code, pending, posted_user)
            .await
        {
            Ok(session) => Ok(session),
            Err(error) => {
                if self.status.get_untracked() == AuthStatus::SigningIn {
                    self.status.set(was);
                }
                Err(error)
            }
        }
    }

    async fn finish_sign_in(
        &self,
        config: &AuthConfig,
        code: &str,
        pending: PendingAuth,
        posted_user: Option<String>,
    ) -> Result<Session, AuthError> {
        let provider = config.provider;
        let generation = self.generation.load(Ordering::SeqCst);
        let transport = self.transport_of(config);
        let tokens = transport
            .exchange_code(code, pending.verifier.as_deref(), &pending.redirect_uri)
            .await?;

        let def = def(provider);
        let claims = match &tokens.id_token {
            Some(id_token) if config.jwks_url.is_some() => {
                let jwks = transport.jwks().await?;
                Some(jwt::verify(
                    id_token,
                    &jwks,
                    &jwt::IdTokenChecks {
                        nonce: pending.nonce.as_deref(),
                        issuer: config.issuer.as_deref(),
                        audience: &config.client_id,
                        now_ms: self.clock.now_ms(),
                    },
                )?)
            }
            Some(id_token) => Some(jwt::claims(id_token)?),
            None => None,
        };

        let mut user = match &config.userinfo_url {
            Some(_) => Some(transport.userinfo(&tokens.access_token).await?),
            None => claims.as_ref().map(UserInfo::from_claims),
        };
        if let (Some(user), Some(posted)) = (user.as_mut(), posted_user.as_deref()) {
            apple_user(user, posted);
        }
        let session = Session {
            provider,
            access_token: tokens.access_token,
            refresh_token: tokens.refresh_token,
            id_token: tokens.id_token,
            expires_at: tokens
                .expires_in
                .filter(|s| *s > 0)
                .map(|s| self.clock.now_ms() + s * 1000)
                .unwrap_or(0),
            scope: tokens
                .scope
                .unwrap_or_else(|| config.scopes.join(def.scope_separator)),
        };
        self.adopt(generation, session, user).await
    }

    pub async fn refresh(&self) -> Result<Session, AuthError> {
        let Some(current) = self.session.get_untracked() else {
            return Err(AuthError::Unknown("no session to refresh".to_owned()));
        };
        let Some(refresh_token) = current.refresh_token.clone() else {
            self.error.set(Some(AuthError::InvalidGrant));
            return Err(AuthError::InvalidGrant);
        };
        let config = self.resolved(current.provider).await?;
        self.error.set(None);
        self.status.set(AuthStatus::Refreshing);
        let (future, started) = self.join_or_start_refresh(config, refresh_token);
        let result = future.await;
        if let Some(mine) = started {
            self.refresh_flight.with(|f| {
                if f.as_ref().is_some_and(|flight| Arc::ptr_eq(flight, &mine)) {
                    *f = None;
                }
            });
        }
        let still_current = self.session.get_untracked().is_some_and(|live| {
            live.provider == current.provider
                && live.refresh_token.as_deref() == current.refresh_token.as_deref()
        });
        match result {
            Ok(mut session) => {
                if session.refresh_token.is_none() {
                    session.refresh_token = current.refresh_token.clone();
                }
                if session.id_token.is_none() {
                    session.id_token = current.id_token.clone();
                }
                if still_current {
                    let user = self.user.get_untracked();
                    self.publish(Some(session.clone()), user.clone(), AuthStatus::SignedIn);
                    let key = session.provider.storage_key();
                    if let Err(error) = self.persist(key, session.clone(), user).await {
                        self.error.set(Some(error.clone()));
                        return Err(error);
                    }
                }
                Ok(session)
            }
            Err(error) => {
                if error == AuthError::InvalidGrant {
                    if still_current {
                        self.publish(None, None, AuthStatus::SignedOut);
                        self.error.set(Some(error.clone()));
                        if let Err(store) = self.forget(current.provider.storage_key()).await {
                            self.error.set(Some(store));
                        }
                    }
                } else if still_current {
                    self.error.set(Some(error.clone()));
                    self.status.set(AuthStatus::SignedIn);
                }
                Err(error)
            }
        }
    }

    fn join_or_start_refresh(
        &self,
        config: AuthConfig,
        refresh_token: String,
    ) -> (RefreshFut, Option<Arc<RefreshFlight>>) {
        let existing = self.refresh_flight.with(|f| f.clone());
        if let Some(flight) = existing
            && flight.is_for(&refresh_token)
        {
            return (RefreshFlight::join(flight), None);
        }
        let http = Arc::clone(&self.http);
        let clock = Arc::clone(&self.clock);
        let provider = config.provider;
        let scopes = config.scopes.join(" ");
        let work: flight::Work = {
            let refresh_token = refresh_token.clone();
            Box::pin(async move {
                let transport = Transport { http, config };
                let tokens = transport.exchange_refresh(&refresh_token).await?;
                Ok(Session {
                    provider,
                    access_token: tokens.access_token,
                    refresh_token: tokens.refresh_token,
                    id_token: tokens.id_token,
                    expires_at: tokens
                        .expires_in
                        .filter(|s| *s > 0)
                        .map(|s| clock.now_ms() + s * 1000)
                        .unwrap_or(0),
                    scope: tokens.scope.unwrap_or(scopes),
                })
            })
        };
        let (flight, future) = RefreshFlight::start(work, refresh_token);
        self.refresh_flight.with(|f| *f = Some(Arc::clone(&flight)));
        (future, Some(flight))
    }

    pub async fn sign_out(&self) -> Result<(), AuthError> {
        self.generation.fetch_add(1, Ordering::SeqCst);
        if let Some(attempt) = self.attempt.with(Option::take) {
            attempt.cancel.cancel();
        }
        self.pending.with(HashMap::clear);
        let session = self.session.get_untracked();
        self.publish(None, None, AuthStatus::SignedOut);
        let Some(session) = session else {
            return Ok(());
        };
        let result = self.drop_session(&session).await;
        if let Err(error) = &result {
            self.error.set(Some(error.clone()));
        }
        result
    }

    async fn drop_session(&self, session: &Session) -> Result<(), AuthError> {
        let cleared = self.forget(session.provider.storage_key()).await;
        let config = self.resolved(session.provider).await?;
        let revoked = self.transport_of(&config).revoke(session).await;
        let native = launch::native_sign_out(session.provider).await;
        cleared.and(revoked).and(native)
    }

    pub fn restore(&self, provider: ProviderId) -> Result<Option<Session>, AuthError> {
        let key = provider.storage_key();
        match self.store.load(key)? {
            Some(session) => {
                let user = self.store.load_user(key).ok().flatten();
                self.publish(Some(session.clone()), user, AuthStatus::SignedIn);
                Ok(Some(session))
            }
            None => Ok(None),
        }
    }

    pub async fn resume(&self, provider: ProviderId) -> Result<Option<Session>, AuthError> {
        let generation = self.generation.load(Ordering::SeqCst);
        let Some((session, user)) = self.load_stored(provider).await? else {
            return Ok(None);
        };
        if self.generation.load(Ordering::SeqCst) != generation {
            return Ok(None);
        }
        let expired = session.expired(self.clock.now_ms());
        if expired && session.refresh_token.is_none() && !session.is_identity_only() {
            self.forget(provider.storage_key()).await?;
            return Ok(None);
        }
        self.publish(Some(session.clone()), user.clone(), AuthStatus::SignedIn);
        if expired && session.refresh_token.is_some() {
            let _ = self.refresh().await;
        }
        if user.is_none() {
            self.recover_user(provider).await;
        }
        Ok(self.session.get_untracked())
    }

    async fn recover_user(&self, provider: ProviderId) {
        let Some(session) = self.session.get_untracked() else {
            return;
        };
        let Ok(config) = self.resolved(provider).await else {
            return;
        };
        let fetched = match &config.userinfo_url {
            Some(_) if !session.is_identity_only() => self
                .transport_of(&config)
                .userinfo(&session.access_token)
                .await
                .ok(),
            _ => session
                .id_token
                .as_deref()
                .and_then(|token| jwt::claims(token).ok())
                .map(|claims| UserInfo::from_claims(&claims)),
        };
        let unchanged = self.session.get_untracked().as_ref() == Some(&session);
        if let Some(user) = fetched.filter(|_| unchanged) {
            self.user.set(Some(user.clone()));
            let _ = self
                .persist(provider.storage_key(), session, Some(user))
                .await;
        }
    }

    fn publish(&self, session: Option<Session>, user: Option<UserInfo>, status: AuthStatus) {
        self.session.set(session);
        self.user.set(user);
        self.status.set(status);
        self.error.set(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apple_posts_the_name_and_email_only_once() {
        let mut user = UserInfo::from_claims(&serde_json::json!({"sub": "a"}));
        apple_user(
            &mut user,
            r#"{"name":{"firstName":"Ada","lastName":"Lovelace"},"email":"ada@example.test"}"#,
        );
        assert_eq!(user.name.as_deref(), Some("Ada Lovelace"));
        assert_eq!(user.email.as_deref(), Some("ada@example.test"));
        let later = keep_known(
            UserInfo::from_claims(&serde_json::json!({"sub": "a"})),
            Some(user),
        );
        assert_eq!(later.name.as_deref(), Some("Ada Lovelace"));
    }

    #[test]
    fn a_late_store_write_does_not_bring_back_a_cleared_session() {
        let writes = Writes::default();
        let older = writes.next();
        let newer = writes.next();
        let mut ran = Vec::new();
        writes
            .apply("k", newer, || {
                ran.push("clear");
                Ok(())
            })
            .unwrap();
        writes
            .apply("k", older, || {
                ran.push("save");
                Ok(())
            })
            .unwrap();
        assert_eq!(ran, ["clear"]);
    }
}
