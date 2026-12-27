use crate::provider::ProviderId;
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Session {
    pub provider: ProviderId,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub expires_at: i64,
    pub scope: String,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("provider", &self.provider)
            .field("access_token", &"[redacted]")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[redacted]"),
            )
            .field("id_token", &self.id_token.as_ref().map(|_| "[redacted]"))
            .field("expires_at", &self.expires_at)
            .field("scope", &self.scope)
            .finish()
    }
}

pub const EXPIRY_TOLERANCE_MS: i64 = 60_000;

impl Session {
    pub(crate) fn is_identity_only(&self) -> bool {
        self.id_token.as_deref() == Some(self.access_token.as_str())
    }

    pub fn expired(&self, now_ms: i64) -> bool {
        self.expires_at != 0 && now_ms.saturating_add(EXPIRY_TOLERANCE_MS) >= self.expires_at
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize, Debug)]
pub struct UserInfo {
    pub sub: String,
    pub name: Option<String>,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub picture: Option<String>,
    pub raw: serde_json::Value,
}

impl UserInfo {
    pub(crate) fn from_json(value: &serde_json::Value, provider: ProviderId) -> Self {
        let data = value.get("data").unwrap_or(value);
        let sub = str_or_number(data, &["sub", "id"]).unwrap_or_default();
        let picture = match (provider, field(data, &["avatar"])) {
            (ProviderId::Discord, Some(avatar)) => Some(format!(
                "https://cdn.discordapp.com/avatars/{sub}/{avatar}.png"
            )),
            _ => picture_field(data),
        };
        Self {
            sub,
            name: field(data, &["name", "global_name", "username", "login"]),
            email: field(data, &["email"]),
            email_verified: bool_field(data, &["email_verified", "verified"]),
            picture,
            raw: value.clone(),
        }
    }

    pub(crate) fn from_claims(claims: &serde_json::Value) -> Self {
        Self {
            sub: str_or_number(claims, &["sub", "id"]).unwrap_or_default(),
            name: field(claims, &["name"]),
            email: field(claims, &["email"]),
            email_verified: bool_field(claims, &["email_verified"]),
            picture: picture_field(claims),
            raw: claims.clone(),
        }
    }
}

fn field(data: &serde_json::Value, names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|name| data.get(*name).and_then(|v| v.as_str()))
        .map(str::to_owned)
}

fn bool_field(data: &serde_json::Value, names: &[&str]) -> Option<bool> {
    names
        .iter()
        .find_map(|name| data.get(*name).and_then(|v| v.as_bool()))
}

fn str_or_number(data: &serde_json::Value, names: &[&str]) -> Option<String> {
    names.iter().find_map(|name| {
        data.get(*name).and_then(|v| {
            v.as_str()
                .map(str::to_owned)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
        })
    })
}

fn picture_field(data: &serde_json::Value) -> Option<String> {
    data.get("picture")
        .and_then(|p| match p {
            serde_json::Value::String(url) => Some(url.clone()),
            other => other
                .pointer("/data/url")
                .and_then(|u| u.as_str())
                .map(str::to_owned),
        })
        .or_else(|| field(data, &["avatar_url", "profile_image_url"]))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthStatus {
    Idle,
    Authorizing,
    SigningIn,
    Refreshing,
    SignedIn,
    SignedOut,
}

impl AuthStatus {
    pub fn code(self) -> &'static str {
        match self {
            Self::Idle | Self::SignedOut => "idle",
            Self::Authorizing => "authorizing",
            Self::SigningIn => "exchanging",
            Self::Refreshing => "refreshing",
            Self::SignedIn => "authenticated",
        }
    }
}
