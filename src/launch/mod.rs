#[cfg(target_os = "android")]
mod android;
#[cfg(any(target_os = "macos", target_os = "ios"))]
mod apple;
#[cfg(not(target_arch = "wasm32"))]
mod loopback;
pub(crate) mod wait;
#[cfg(target_arch = "wasm32")]
mod web;

use crate::error::AuthError;
use crate::provider::{ProviderId, RedirectKind};
pub use wait::LocalFuture as LaunchFuture;

#[cfg(any(target_os = "android", test))]
pub(crate) enum Tab {
    Callback(String),
    Closed,
    Unanswered,
}

#[cfg(any(target_os = "android", test))]
pub(crate) async fn redirect_or_closed_tab(
    redirect: impl std::future::Future<Output = Result<String, AuthError>>,
    tab: impl std::future::Future<Output = Result<Tab, AuthError>>,
    closed_grace: std::time::Duration,
) -> Result<String, AuthError> {
    let tab = async {
        match tab.await? {
            Tab::Callback(url) => Ok(url),
            Tab::Unanswered => std::future::pending().await,
            Tab::Closed => {
                wait::sleep(closed_grace).await;
                Err(AuthError::AccessDenied)
            }
        }
    };
    wait::race(redirect, tab).await
}

pub trait Launcher: Send + Sync + 'static {
    fn prepare(
        &self,
        redirect_uri: &str,
        ephemeral: bool,
    ) -> Result<Box<dyn PendingRedirect>, AuthError>;
}

pub trait PendingRedirect {
    fn redirect_uri(&self) -> String;

    fn open(
        self: Box<Self>,
        url: String,
        state: String,
    ) -> LaunchFuture<'static, Result<String, AuthError>>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PlatformLauncher;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeCredential {
    pub id_token: String,
    pub authorization_code: Option<String>,
    pub name: Option<String>,
    pub email: Option<String>,
}

pub(crate) fn platform_name() -> &'static str {
    if cfg!(target_arch = "wasm32") {
        "web"
    } else if cfg!(target_os = "ios") {
        "ios"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "android") {
        "android"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    }
}

pub(crate) fn native_provider(provider: ProviderId) -> bool {
    match provider {
        ProviderId::Apple => cfg!(any(target_os = "ios", target_os = "macos")),
        ProviderId::Google => cfg!(target_os = "android"),
        _ => false,
    }
}

#[allow(unused_variables)]
pub(crate) async fn native_sign_in(
    provider: ProviderId,
    nonce: &str,
    audience: Option<&str>,
) -> Result<Option<NativeCredential>, AuthError> {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    if provider == ProviderId::Apple {
        return apple::sign_in_with_apple(nonce).await;
    }
    #[cfg(target_os = "android")]
    if provider == ProviderId::Google
        && let Some(server_client_id) = audience
    {
        return android::sign_in_with_google(server_client_id, nonce).await;
    }
    Ok(None)
}

pub(crate) async fn native_sign_out(provider: ProviderId) -> Result<(), AuthError> {
    #[cfg(target_os = "android")]
    if provider == ProviderId::Google {
        return android::clear_credential_state().await;
    }
    let _ = provider;
    Ok(())
}

#[cfg(any(target_os = "android", target_os = "windows", target_os = "linux"))]
pub(crate) async fn matching_link(scheme: String, state: String) -> Result<String, AuthError> {
    loop {
        let link = nsh_core::prelude::next_url_scheme_open_for(scheme.clone()).await;
        if state_of(&link).as_deref() == Some(state.as_str()) {
            return Ok(link);
        }
    }
}

#[cfg(any(
    target_os = "android",
    target_os = "windows",
    target_os = "linux",
    target_arch = "wasm32",
    test
))]
fn state_of(link: &str) -> Option<String> {
    let url = url::Url::parse(link).ok()?;
    let fragment = url.fragment().unwrap_or_default().to_owned();
    url.query_pairs()
        .chain(url::form_urlencoded::parse(fragment.as_bytes()))
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
}

#[cfg(not(any(target_arch = "wasm32", target_os = "ios", target_os = "android")))]
pub(crate) async fn open_browser(url: &str) -> Result<(), AuthError> {
    if nsh_core::prelude::open_url(url).await {
        Ok(())
    } else {
        Err(AuthError::NoLauncher)
    }
}

impl Launcher for PlatformLauncher {
    fn prepare(
        &self,
        redirect_uri: &str,
        ephemeral: bool,
    ) -> Result<Box<dyn PendingRedirect>, AuthError> {
        let kind = RedirectKind::of(redirect_uri)?;
        #[cfg(not(target_arch = "wasm32"))]
        if let RedirectKind::Loopback { .. } = kind {
            return Ok(Box::new(LoopbackRedirect {
                listener: loopback::Loopback::listen(redirect_uri)?,
                ephemeral,
            }));
        }
        Ok(Box::new(SchemeRedirect {
            redirect_uri: redirect_uri.to_owned(),
            kind,
            ephemeral,
        }))
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct LoopbackRedirect {
    listener: loopback::Loopback,
    ephemeral: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl PendingRedirect for LoopbackRedirect {
    fn redirect_uri(&self) -> String {
        self.listener.redirect_uri()
    }

    fn open(
        self: Box<Self>,
        url: String,
        state: String,
    ) -> LaunchFuture<'static, Result<String, AuthError>> {
        Box::pin(async move {
            let received = self.listener.wait(state);
            #[cfg(target_os = "ios")]
            {
                let sheet = apple::web_session(url, None, self.ephemeral);
                wait::race(received, sheet).await
            }
            #[cfg(target_os = "android")]
            {
                let tab = android::custom_tab(&url, None, self.ephemeral);
                redirect_or_closed_tab(received, tab, std::time::Duration::from_secs(3)).await
            }
            #[cfg(not(any(target_os = "ios", target_os = "android")))]
            {
                let _ = self.ephemeral;
                open_browser(&url).await?;
                received.await
            }
        })
    }
}

struct SchemeRedirect {
    redirect_uri: String,
    kind: RedirectKind,
    ephemeral: bool,
}

impl PendingRedirect for SchemeRedirect {
    fn redirect_uri(&self) -> String {
        self.redirect_uri.clone()
    }

    #[allow(unused_variables)]
    fn open(
        self: Box<Self>,
        url: String,
        state: String,
    ) -> LaunchFuture<'static, Result<String, AuthError>> {
        Box::pin(async move {
            #[cfg(target_arch = "wasm32")]
            {
                let _ = (self.kind, self.ephemeral);
                web::popup(url, self.redirect_uri, state).await
            }
            #[cfg(not(target_arch = "wasm32"))]
            {
                let RedirectKind::CustomScheme { scheme } = self.kind else {
                    return Err(AuthError::Unknown(
                        "an https redirect_uri cannot return to a native app: use a custom scheme, a loopback address or return_uri".to_owned(),
                    ));
                };
                #[cfg(any(target_os = "ios", target_os = "macos"))]
                {
                    apple::web_session(url, Some(scheme), self.ephemeral).await
                }
                #[cfg(target_os = "android")]
                {
                    android::scheme_redirect(url, scheme, state, self.ephemeral).await
                }
                #[cfg(any(target_os = "windows", target_os = "linux"))]
                {
                    let _ = self.ephemeral;
                    let link = matching_link(scheme, state);
                    let open = async {
                        open_browser(&url).await?;
                        std::future::pending().await
                    };
                    wait::race(link, open).await
                }
                #[cfg(not(any(
                    target_os = "ios",
                    target_os = "macos",
                    target_os = "android",
                    target_os = "windows",
                    target_os = "linux"
                )))]
                {
                    Err(AuthError::NoLauncher)
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::Duration;

    async fn redirect_after(millis: u64) -> Result<String, AuthError> {
        wait::sleep(Duration::from_millis(millis)).await;
        Ok("redirect".to_owned())
    }

    #[tokio::test]
    async fn a_tab_android_gave_no_answer_for_keeps_waiting_for_the_redirect() {
        let tab = async { Ok(Tab::Unanswered) };
        let grace = Duration::from_millis(10);
        let result = redirect_or_closed_tab(redirect_after(150), tab, grace).await;
        assert_eq!(result.as_deref(), Ok("redirect"));
    }

    #[tokio::test]
    async fn a_closed_tab_is_a_denial_after_the_grace() {
        let tab = async { Ok(Tab::Closed) };
        let grace = Duration::from_millis(10);
        let result = redirect_or_closed_tab(redirect_after(2_000), tab, grace).await;
        assert_eq!(result, Err(AuthError::AccessDenied));
    }

    #[tokio::test]
    async fn a_tab_that_returns_the_redirect_ends_the_wait() {
        let tab = async { Ok(Tab::Callback("from the tab".to_owned())) };
        let grace = Duration::from_millis(10);
        let result = redirect_or_closed_tab(redirect_after(2_000), tab, grace).await;
        assert_eq!(result.as_deref(), Ok("from the tab"));
    }

    #[test]
    fn a_link_state_is_read_from_the_query_or_the_fragment() {
        assert_eq!(state_of("app://cb?code=1&state=a").as_deref(), Some("a"));
        assert_eq!(state_of("app://cb#state=b").as_deref(), Some("b"));
        assert_eq!(state_of("app://cb?code=1"), None);
    }
}
