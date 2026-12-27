use crate::error::AuthError;
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderId {
    Google,
    Facebook,
    Discord,
    Github,
    Apple,
    Microsoft,
    X,
    #[serde(alias = "oidc")]
    GenericOidc,
    Mock,
}

#[allow(non_upper_case_globals)]
impl ProviderId {
    pub const Oidc: ProviderId = ProviderId::GenericOidc;

    pub(crate) fn storage_key(self) -> &'static str {
        match self {
            Self::GenericOidc => "generic_oidc",
            other => other.as_str(),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::Facebook => "facebook",
            Self::Discord => "discord",
            Self::Github => "github",
            Self::Apple => "apple",
            Self::Microsoft => "microsoft",
            Self::X => "x",
            Self::GenericOidc => "oidc",
            Self::Mock => "mock",
        }
    }

    pub fn confidential(self) -> bool {
        def(self).confidential
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedirectKind {
    Loopback { port: u16 },
    CustomScheme { scheme: String },
    WebRedirect,
}

impl RedirectKind {
    pub fn of(uri: &str) -> Result<Self, AuthError> {
        let url = Url::parse(uri)
            .map_err(|e| AuthError::Unknown(format!("redirect_uri is not a URL: {e}")))?;
        let loopback = matches!(url.host(), Some(url::Host::Ipv4(a)) if a.is_loopback())
            || matches!(url.host(), Some(url::Host::Ipv6(a)) if a.is_loopback());
        if cfg!(target_arch = "wasm32")
            && url.scheme() == "http"
            && matches!(url.host(), Some(url::Host::Domain("localhost")))
        {
            return Ok(Self::WebRedirect);
        }
        match url.scheme() {
            "http" if loopback => Ok(Self::Loopback {
                port: url.port_or_known_default().unwrap_or(80),
            }),
            "https" => Ok(Self::WebRedirect),
            scheme if scheme != "http" && scheme != "https" => Ok(Self::CustomScheme {
                scheme: scheme.to_owned(),
            }),
            _ => Err(AuthError::Unknown(
                "redirect_uri must be https, a loopback http URL or a custom scheme".to_owned(),
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizeRequest {
    pub url: String,
    pub redirect: RedirectKind,
}

pub(crate) struct ProviderDef {
    pub auth_url: &'static str,
    pub token_url: &'static str,
    pub userinfo_url: Option<&'static str>,
    pub revoke_url: Option<&'static str>,
    pub jwks_url: Option<&'static str>,
    pub scopes: &'static [&'static str],
    pub scope_separator: &'static str,
    pub use_pkce: bool,
    pub use_nonce: bool,
    pub confidential: bool,
    pub issuer: Option<&'static str>,
    pub authorize_extras: &'static [(&'static str, &'static str)],
}

pub(crate) fn def(id: ProviderId) -> ProviderDef {
    match id {
        ProviderId::Google => ProviderDef {
            auth_url: "https://accounts.google.com/o/oauth2/v2/auth",
            token_url: "https://oauth2.googleapis.com/token",
            userinfo_url: Some("https://openidconnect.googleapis.com/v1/userinfo"),
            revoke_url: Some("https://oauth2.googleapis.com/revoke"),
            jwks_url: Some("https://www.googleapis.com/oauth2/v3/certs"),
            scopes: &["openid", "profile", "email"],
            scope_separator: " ",
            use_pkce: true,
            use_nonce: true,
            confidential: false,
            issuer: Some("https://accounts.google.com"),
            authorize_extras: &[("access_type", "offline"), ("prompt", "consent")],
        },
        ProviderId::Facebook => ProviderDef {
            auth_url: "https://www.facebook.com/v27.0/dialog/oauth",
            token_url: "https://graph.facebook.com/v27.0/oauth/access_token",
            userinfo_url: Some("https://graph.facebook.com/v27.0/me?fields=id,name,email,picture"),
            revoke_url: Some("https://graph.facebook.com/v27.0/me/permissions"),
            jwks_url: Some("https://www.facebook.com/.well-known/oauth/openid/jwks/"),
            scopes: &["openid", "public_profile", "email"],
            scope_separator: " ",
            use_pkce: true,
            use_nonce: true,
            confidential: false,
            issuer: Some("https://www.facebook.com"),
            authorize_extras: &[],
        },
        ProviderId::Discord => ProviderDef {
            auth_url: "https://discord.com/oauth2/authorize",
            token_url: "https://discord.com/api/oauth2/token",
            userinfo_url: Some("https://discord.com/api/users/@me"),
            revoke_url: Some("https://discord.com/api/oauth2/token/revoke"),
            jwks_url: None,
            scopes: &["identify", "email"],
            scope_separator: " ",
            use_pkce: true,
            use_nonce: false,
            confidential: false,
            issuer: None,
            authorize_extras: &[],
        },
        ProviderId::Github => ProviderDef {
            auth_url: "https://github.com/login/oauth/authorize",
            token_url: "https://github.com/login/oauth/access_token",
            userinfo_url: Some("https://api.github.com/user"),
            revoke_url: None,
            jwks_url: None,
            scopes: &["read:user", "user:email"],
            scope_separator: " ",
            use_pkce: true,
            use_nonce: false,
            confidential: true,
            issuer: None,
            authorize_extras: &[],
        },
        ProviderId::Apple => ProviderDef {
            auth_url: "https://appleid.apple.com/auth/authorize",
            token_url: "https://appleid.apple.com/auth/token",
            userinfo_url: None,
            revoke_url: Some("https://appleid.apple.com/auth/revoke"),
            jwks_url: Some("https://appleid.apple.com/auth/keys"),
            scopes: &["openid", "name", "email"],
            scope_separator: " ",
            use_pkce: false,
            use_nonce: true,
            confidential: true,
            issuer: Some("https://appleid.apple.com"),
            authorize_extras: &[("response_mode", "form_post")],
        },
        ProviderId::Microsoft => ProviderDef {
            auth_url: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            token_url: "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            userinfo_url: Some("https://graph.microsoft.com/oidc/userinfo"),
            revoke_url: None,
            jwks_url: Some("https://login.microsoftonline.com/common/discovery/v2.0/keys"),
            scopes: &["openid", "profile", "email", "offline_access", "User.Read"],
            scope_separator: " ",
            use_pkce: true,
            use_nonce: true,
            confidential: false,
            issuer: None,
            authorize_extras: &[],
        },
        ProviderId::X => ProviderDef {
            auth_url: "https://x.com/i/oauth2/authorize",
            token_url: "https://api.x.com/2/oauth2/token",
            userinfo_url: Some("https://api.x.com/2/users/me?user.fields=profile_image_url"),
            revoke_url: Some("https://api.x.com/2/oauth2/revoke"),
            jwks_url: None,
            scopes: &["users.read", "tweet.read", "offline.access"],
            scope_separator: " ",
            use_pkce: true,
            use_nonce: false,
            confidential: false,
            issuer: None,
            authorize_extras: &[],
        },
        ProviderId::GenericOidc | ProviderId::Mock => ProviderDef {
            auth_url: "",
            token_url: "",
            userinfo_url: None,
            revoke_url: None,
            jwks_url: None,
            scopes: &["openid", "profile", "email", "offline_access"],
            scope_separator: " ",
            use_pkce: true,
            use_nonce: true,
            confidential: false,
            issuer: None,
            authorize_extras: &[],
        },
    }
}

pub const DEFAULT_TIMEOUT_MS: u64 = 600_000;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthConfig {
    pub provider: ProviderId,
    pub client_id: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub auth_url: String,
    pub token_url: String,
    pub userinfo_url: Option<String>,
    pub revoke_url: Option<String>,
    pub jwks_url: Option<String>,
    pub broker_url: Option<String>,
    pub use_pkce: bool,
    pub use_nonce: bool,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub return_uri: Option<String>,
    #[serde(default)]
    pub native_audience: Option<String>,
    #[serde(default)]
    pub ephemeral: bool,
    #[serde(default)]
    pub timeout_ms: u64,
}

impl AuthConfig {
    pub fn for_provider(id: ProviderId) -> Self {
        let def = def(id);
        Self {
            provider: id,
            client_id: String::new(),
            redirect_uri: String::new(),
            scopes: def.scopes.iter().map(|s| (*s).to_owned()).collect(),
            auth_url: def.auth_url.to_owned(),
            token_url: def.token_url.to_owned(),
            userinfo_url: def.userinfo_url.map(str::to_owned),
            revoke_url: def.revoke_url.map(str::to_owned),
            jwks_url: def.jwks_url.map(str::to_owned),
            broker_url: None,
            use_pkce: def.use_pkce,
            use_nonce: def.use_nonce,
            issuer: def.issuer.map(str::to_owned),
            return_uri: None,
            native_audience: None,
            ephemeral: false,
            timeout_ms: 0,
        }
    }

    pub fn oidc(issuer: impl Into<String>) -> Self {
        Self::for_provider(ProviderId::GenericOidc).issuer(issuer)
    }

    pub fn client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = client_id.into();
        self
    }

    pub fn redirect_uri(mut self, redirect_uri: impl Into<String>) -> Self {
        self.redirect_uri = redirect_uri.into();
        self
    }

    pub fn scopes(mut self, scopes: impl Into<Vec<String>>) -> Self {
        self.scopes = scopes.into();
        self
    }

    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    pub fn return_uri(mut self, return_uri: impl Into<String>) -> Self {
        self.return_uri = Some(return_uri.into());
        self
    }

    pub fn broker_url(mut self, broker_url: impl Into<String>) -> Self {
        self.broker_url = Some(broker_url.into());
        self
    }

    pub fn native_audience(mut self, audience: impl Into<String>) -> Self {
        self.native_audience = Some(audience.into());
        self
    }

    pub fn ephemeral(mut self, ephemeral: bool) -> Self {
        self.ephemeral = ephemeral;
        self
    }

    pub fn timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    pub(crate) fn timeout(&self) -> std::time::Duration {
        std::time::Duration::from_millis(match self.timeout_ms {
            0 => DEFAULT_TIMEOUT_MS,
            ms => ms,
        })
    }

    pub(crate) fn needs_discovery(&self) -> bool {
        self.issuer.is_some() && (self.auth_url.is_empty() || self.token_url.is_empty())
    }
}
