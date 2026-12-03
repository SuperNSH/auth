use std::sync::Arc;
use std::time::Duration;

use nsh_auth::{Auth, AuthConfig, Http, MemoryStore, ProviderId, SessionStore, SystemClock};
use nsh_core::prelude::*;

use crate::browser::open_system_browser;
use crate::loopback::CallbackServer;
use crate::options::Options;

pub(crate) type Opener = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

const SANDBOX_CLIENT_ID: &str = "nsh-auth-sandbox-client";

const FLOW_TIMEOUT: Duration = Duration::from_secs(10 * 60);

pub(crate) struct ProviderRow {
    pub(crate) id: ProviderId,
    pub(crate) label: &'static str,
    pub(crate) tag: Option<&'static str>,
}

pub(crate) static PROVIDERS: [ProviderRow; 5] = [
    ProviderRow {
        id: ProviderId::Google,
        label: "Continue with Google",
        tag: None,
    },
    ProviderRow {
        id: ProviderId::Facebook,
        label: "Continue with Facebook",
        tag: Some("via broker"),
    },
    ProviderRow {
        id: ProviderId::Discord,
        label: "Continue with Discord",
        tag: None,
    },
    ProviderRow {
        id: ProviderId::Github,
        label: "Continue with GitHub",
        tag: Some("via broker"),
    },
    ProviderRow {
        id: ProviderId::Mock,
        label: "Mock provider",
        tag: Some("local"),
    },
];

pub(crate) fn parse_provider(name: &str) -> Option<ProviderId> {
    match name {
        "google" => Some(ProviderId::Google),
        "facebook" => Some(ProviderId::Facebook),
        "discord" => Some(ProviderId::Discord),
        "github" => Some(ProviderId::Github),
        "mock" => Some(ProviderId::Mock),
        _ => None,
    }
}

#[derive(Clone)]
pub(crate) struct Launcher {
    pub(crate) auth: Arc<Auth>,
    pub(crate) server: Option<Arc<CallbackServer>>,
    pub(crate) session: Signal<Option<nsh_auth::Session>>,
    pub(crate) user: Signal<Option<nsh_auth::UserInfo>>,
    pub(crate) status: Signal<nsh_auth::AuthStatus>,
    pub(crate) error: Signal<Option<nsh_auth::AuthError>>,
    pub(crate) active: Signal<bool>,
    pub(crate) local_error: Signal<Option<SharedString>>,
    pub(crate) redirect_origin: SharedString,
    pub(crate) startup_provider: Option<ProviderId>,
    pub(crate) opener: Opener,
    generation: Stored<u64>,
    pending: Stored<Option<Spawned<()>>>,
    watchdog: Stored<Option<Spawned<()>>>,
    sign_out_task: Stored<Option<Spawned<()>>>,
    owner: Owner,
}

impl Launcher {
    pub(crate) fn connect() -> Result<Self, String> {
        let options = Options::from_env();
        let (store, store_note) = crate::session_store::select(&options)?;
        log::info!("{store_note}");
        Self::connect_with(store, &options)
    }

    pub(crate) fn connect_with(
        store: Arc<dyn SessionStore>,
        options: &Options,
    ) -> Result<Self, String> {
        let (http, transport_note) = crate::nsh_http_transport::select(options.transport)?;
        log::info!("{transport_note}");
        Self::connect_with_http(store, http, options)
    }

    pub(crate) fn connect_with_http(
        store: Arc<dyn SessionStore>,
        http: Arc<dyn Http>,
        options: &Options,
    ) -> Result<Self, String> {
        let (server, redirect, bind_error) = match CallbackServer::bind(options.redirect_port) {
            Ok(server) => {
                let redirect = server.redirect_uri();
                (Some(server), redirect, None)
            }
            Err(error) => (
                None,
                "http://127.0.0.1:0/callback".to_owned(),
                Some(SharedString::from(crate::loopback::bind_error(
                    options.redirect_port,
                    &error,
                ))),
            ),
        };
        let (owner, auth) = nsh_core::element::create_root(|| {
            let first = build_config(PROVIDERS[0].id, &redirect, options);
            let auth = Auth::new(first, store, Arc::new(SystemClock), http);
            for row in PROVIDERS.iter().skip(1) {
                auth.register(build_config(row.id, &redirect, options));
            }
            auth
        });
        for row in &PROVIDERS {
            match auth.restore(row.id) {
                Ok(Some(session)) => {
                    log::info!(
                        "restored a {} session from storage",
                        session.provider.as_str()
                    )
                }
                Ok(None) => {}
                Err(error) => log::info!("restoring {} failed: {error}", row.id.as_str()),
            }
        }
        let startup_provider = options.provider.as_deref().and_then(parse_provider);
        let unknown = match (options.provider.as_deref(), startup_provider) {
            (Some(name), None) => Some(SharedString::from(format!(
                "Unknown provider \"{name}\". Try google, facebook, discord, github or mock."
            ))),
            _ => None,
        };
        let launcher = Self {
            session: auth.session,
            user: auth.user,
            status: auth.status,
            error: auth.error,
            auth: Arc::new(auth),
            server,
            active: signal(false),
            local_error: signal(None),
            redirect_origin: redirect.into(),
            startup_provider,
            opener: Arc::new(open_system_browser),
            generation: stored(0_u64),
            pending: stored(None),
            watchdog: stored(None),
            sign_out_task: stored(None),
            owner,
        };
        let initial_error = unknown.or(bind_error);
        if let Some(message) = initial_error {
            launcher.local_error.set(Some(message));
        }
        Ok(launcher)
    }
}

fn build_config(provider: ProviderId, redirect_uri: &str, options: &Options) -> AuthConfig {
    let mut config = AuthConfig::for_provider(provider)
        .client_id(SANDBOX_CLIENT_ID)
        .redirect_uri(redirect_uri.to_owned());
    if provider.confidential() {
        config.broker_url = Some(options.broker_url.clone());
    }
    if provider == ProviderId::Mock {
        let base = options
            .mock_url
            .as_deref()
            .unwrap_or("http://127.0.0.1:8755")
            .trim_end_matches('/')
            .to_owned();
        config.auth_url = format!("{base}/mock/authorize");
        config.token_url = format!("{base}/mock/token");
        config.userinfo_url = Some(format!("{base}/mock/userinfo"));
        config.revoke_url = Some(format!("{base}/mock/revoke"));
        config.jwks_url = Some(format!("{base}/mock/.well-known/jwks.json"));
    }
    config
}

fn redacted_url(url: &str) -> String {
    let Some((base, query)) = url.split_once('?') else {
        return url.to_owned();
    };
    let pairs: Vec<String> = query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some(("state", _)) | Some(("nonce", _)) => {
                let (key, _) = pair.split_once('=').expect("checked above");
                format!("{key}=<redacted>")
            }
            _ => pair.to_owned(),
        })
        .collect();
    format!("{base}?{}", pairs.join("&"))
}

pub(crate) fn sign_in(launcher: &Launcher, provider: ProviderId) {
    if launcher.active.get_untracked() {
        return;
    }
    let Some(server) = launcher.server.as_ref() else {
        return;
    };
    launcher.local_error.set(None);
    launcher.active.set(true);
    let attempt = launcher.generation.with(|generation| {
        *generation += 1;
        *generation
    });
    let receiver = server.register();
    let request = match launcher.auth.authorize_request(provider) {
        Ok(request) => request,
        Err(error) => {
            launcher
                .local_error
                .set(Some(SharedString::from(error.to_string())));
            launcher.active.set(false);
            return;
        }
    };
    log::info!("authorize {provider:?} -> {}", redacted_url(&request.url));

    let auth = Arc::clone(&launcher.auth);
    let opener = Arc::clone(&launcher.opener);
    let active = launcher.active;
    let local_error = launcher.local_error;
    let generation = launcher.generation;
    let flow_server = Arc::clone(server);
    let origin = launcher.redirect_origin.clone();
    let pending = launcher.pending;
    let watchdog = launcher.watchdog;
    if let Some(previous) = pending.replace(None) {
        previous.cancel();
    }
    if let Some(previous) = watchdog.replace(None) {
        previous.cancel();
    }
    let task = spawn(async move {
        let opener = Arc::clone(&opener);
        let opened = blocking(move || opener(&request.url)).await;
        let opened = opened.unwrap_or_else(|error| Err(error.to_string()));
        if let Err(message) = opened {
            local_error.set(Some(SharedString::from(format!(
                "Couldn't open the browser: {message}. The authorize URL is in the log."
            ))));
            flow_server.clear();
            active.set(false);
            return;
        }
        log::info!("browser opened; waiting for the callback on {origin}");
        let callback = blocking(move || receiver.recv()).await;
        let callback_url = match callback {
            Ok(Ok(url)) => url,
            Ok(Err(_)) | Err(_) => {
                active.set(false);
                return;
            }
        };
        generation.with(|generation| *generation += 1);
        flow_server.clear();
        log::info!("callback received on {origin}; completing the {provider:?} flow");
        match auth.complete(provider, &callback_url).await {
            Ok(session) => log::info!("{provider:?} sign-in complete (scope: {})", session.scope),
            Err(error) => log::info!("{provider:?} sign-in failed: {error}"),
        }
        active.set(false);
    });
    pending.replace(Some(task));
    let timeout_server = Arc::clone(server);
    watchdog.replace(Some(set_timeout(FLOW_TIMEOUT, move || {
        if generation.with(|generation| *generation) == attempt && active.get_untracked() {
            timeout_server.clear();
            if let Some(task) = pending.replace(None) {
                task.cancel();
            }
            active.set(false);
            log::info!("sign-in timed out; no callback within 10 minutes");
        }
    })));
}

pub(crate) fn sign_out(launcher: &Launcher) {
    let auth = Arc::clone(&launcher.auth);
    let task = launcher.owner.run(|| {
        spawn(async move {
            match auth.sign_out().await {
                Ok(()) => log::info!("signed out"),
                Err(error) => log::info!("sign-out failed: {error}"),
            }
        })
    });
    launcher.sign_out_task.replace(Some(task));
}

pub fn print_authorize_url(options: &Options) -> std::process::ExitCode {
    let Some(provider) = options.provider.as_deref().and_then(parse_provider) else {
        eprintln!("--print-urls needs --provider google|facebook|discord|github|mock");
        return std::process::ExitCode::FAILURE;
    };
    let server = match CallbackServer::bind(options.redirect_port) {
        Ok(server) => server,
        Err(error) => {
            eprintln!(
                "{}",
                crate::loopback::bind_error(options.redirect_port, &error)
            );
            return std::process::ExitCode::FAILURE;
        }
    };
    let (http, _transport_note) = match crate::nsh_http_transport::select(options.transport) {
        Ok(selected) => selected,
        Err(error) => {
            eprintln!("{error}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let runtime = nsh_core::element::reactive::Runtime::default();
    let _entered = runtime.enter();
    let (_owner, request) = nsh_core::element::create_root(|| {
        let auth = Auth::new(
            build_config(provider, &server.redirect_uri(), options),
            Arc::new(MemoryStore::new()),
            Arc::new(SystemClock),
            http,
        );
        auth.authorize_request(provider)
    });
    server.cancel();
    let _ = server.wait_closed(Duration::from_secs(1));
    match request {
        Ok(request) => {
            println!("{}", request.url);
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::redacted_url;

    #[test]
    fn the_log_redacts_state_and_nonce_but_keeps_the_rest() {
        let url = "https://accounts.google.com/o/oauth2/v2/auth?response_type=code&client_id=nsh-auth-sandbox-client&redirect_uri=http%3A%2F%2F127.0.0.1%3A63333%2Fcallback&scope=openid+email+profile&state=S3CRET&nonce=N3CRET&code_challenge=CH4LLENGE&code_challenge_method=S256";
        let logged = redacted_url(url);
        assert!(logged.contains("state=<redacted>"), "{logged}");
        assert!(logged.contains("nonce=<redacted>"), "{logged}");
        assert!(!logged.contains("S3CRET"), "{logged}");
        assert!(!logged.contains("N3CRET"), "{logged}");
        assert!(logged.contains("code_challenge=CH4LLENGE"), "{logged}");
        assert!(logged.contains("scope=openid+email+profile"), "{logged}");
        assert!(
            logged.starts_with("https://accounts.google.com/o/oauth2/v2/auth?"),
            "{logged}"
        );
    }

    #[test]
    fn a_url_without_a_query_is_logged_unchanged() {
        assert_eq!(
            redacted_url("https://accounts.google.com/o/oauth2/v2/auth"),
            "https://accounts.google.com/o/oauth2/v2/auth"
        );
    }
}
