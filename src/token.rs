use crate::error::AuthError;
use crate::http::{Http, HttpReply};
use crate::provider::{AuthConfig, ProviderId};
use crate::session::{Session, UserInfo};
use serde_json::{Value, json};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub(crate) struct TokenResponse {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub expires_in: Option<i64>,
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Grant {
    Code,
    Refresh,
}

pub(crate) struct Transport {
    pub http: Arc<dyn Http>,
    pub config: AuthConfig,
}

fn broker_endpoints(broker: &str) -> (String, String) {
    let Ok(parsed) = url::Url::parse(broker) else {
        return (broker.to_owned(), broker.to_owned());
    };
    let path = parsed.path().trim_end_matches('/').to_owned();
    let with_path = |path: &str| {
        let mut url = parsed.clone();
        url.set_path(path);
        url.to_string()
    };
    if path.is_empty() {
        (with_path("/token"), with_path("/revoke"))
    } else if let Some(prefix) = path.strip_suffix("/token") {
        (broker.to_owned(), with_path(&format!("{prefix}/revoke")))
    } else {
        (broker.to_owned(), broker.to_owned())
    }
}

impl Transport {
    pub async fn exchange_code(
        &self,
        code: &str,
        verifier: Option<&str>,
        redirect_uri: &str,
    ) -> Result<TokenResponse, AuthError> {
        let mut form = vec![
            ("grant_type", "authorization_code".to_owned()),
            ("code", code.to_owned()),
            ("redirect_uri", redirect_uri.to_owned()),
            ("client_id", self.config.client_id.clone()),
        ];
        if let Some(verifier) = verifier {
            form.push(("code_verifier", verifier.to_owned()));
        }
        self.token(&form, Grant::Code).await
    }

    pub async fn exchange_refresh(&self, refresh_token: &str) -> Result<TokenResponse, AuthError> {
        let form = vec![
            ("grant_type", "refresh_token".to_owned()),
            ("refresh_token", refresh_token.to_owned()),
            ("client_id", self.config.client_id.clone()),
        ];
        self.token(&form, Grant::Refresh).await
    }

    async fn token(
        &self,
        form: &[(&str, String)],
        grant: Grant,
    ) -> Result<TokenResponse, AuthError> {
        match &self.config.broker_url {
            Some(broker) => {
                let mut body = json!({"provider": self.config.provider.as_str()});
                for (key, value) in form {
                    body[*key] = json!(value);
                }
                let (url, _) = broker_endpoints(broker);
                let reply = self.http.post_json(&url, &body, None).await?;
                parse_token_response(&reply, grant, true)
            }
            None => {
                let reply = self
                    .http
                    .post_form(&self.config.token_url, form, None)
                    .await?;
                parse_token_response(&reply, grant, false)
            }
        }
    }

    pub async fn userinfo(&self, access_token: &str) -> Result<UserInfo, AuthError> {
        let url = self.config.userinfo_url.as_deref().ok_or_else(|| {
            AuthError::Unknown(format!(
                "{} has no userinfo endpoint",
                self.config.provider.as_str()
            ))
        })?;
        let reply = self.http.get_json(url, Some(access_token)).await?;
        check_status(&reply, "userinfo")?;
        let value: Value =
            serde_json::from_str(&reply.body).map_err(|e| AuthError::Unknown(e.to_string()))?;
        let mut user = UserInfo::from_json(&value, self.config.provider);
        if self.config.provider == ProviderId::Github && user.email.is_none() {
            let emails = format!("{}/emails", url.trim_end_matches('/'));
            if let Some(email) = self.primary_email(&emails, access_token).await {
                user.email = Some(email);
                user.email_verified = Some(true);
            }
        }
        Ok(user)
    }

    async fn primary_email(&self, url: &str, access_token: &str) -> Option<String> {
        let reply = self.http.get_json(url, Some(access_token)).await.ok()?;
        if !reply.ok() {
            return None;
        }
        let emails: Value = serde_json::from_str(&reply.body).ok()?;
        emails
            .as_array()?
            .iter()
            .find(|e| e["primary"] == true && e["verified"] == true)?["email"]
            .as_str()
            .map(str::to_owned)
    }

    pub async fn jwks(&self) -> Result<Value, AuthError> {
        let url = self.config.jwks_url.as_deref().ok_or_else(|| {
            AuthError::Unknown(format!(
                "{} has no jwks endpoint",
                self.config.provider.as_str()
            ))
        })?;
        let reply = self.http.get_json(url, None).await?;
        check_status(&reply, "jwks")?;
        serde_json::from_str(&reply.body).map_err(|e| AuthError::Unknown(e.to_string()))
    }

    pub async fn revoke(&self, session: &Session) -> Result<(), AuthError> {
        if session.is_identity_only() {
            return Ok(());
        }
        let provider = self.config.provider;
        let (token, hint) = match &session.refresh_token {
            Some(refresh) if !matches!(provider, ProviderId::Facebook | ProviderId::Github) => {
                (refresh.as_str(), "refresh_token")
            }
            _ => (session.access_token.as_str(), "access_token"),
        };
        let client_id = self.config.client_id.clone();
        if let Some(broker) = &self.config.broker_url {
            let body = json!({
                "provider": provider.as_str(),
                "grant_type": "revoke",
                "token": token,
                "token_type_hint": hint,
                "client_id": client_id,
            });
            let (_, url) = broker_endpoints(broker);
            let reply = self.http.post_json(&url, &body, None).await?;
            if !reply.ok() {
                return Err(broker_status_error(reply.status));
            }
            return Ok(());
        }
        if provider == ProviderId::Apple {
            return Err(AuthError::BrokerError(
                "apple revocation needs a broker that holds the client secret".to_owned(),
            ));
        }
        let Some(url) = self.config.revoke_url.clone() else {
            return Ok(());
        };
        let reply = match provider {
            ProviderId::Facebook => self.http.delete(&url, token).await?,
            ProviderId::Google => {
                self.http
                    .post_form(&url, &[("token", token.to_owned())], None)
                    .await?
            }
            _ => {
                let form = [
                    ("token", token.to_owned()),
                    ("token_type_hint", hint.to_owned()),
                    ("client_id", client_id),
                ];
                self.http.post_form(&url, &form, None).await?
            }
        };
        check_status(&reply, "revoke")
    }
}

fn check_status(reply: &HttpReply, what: &str) -> Result<(), AuthError> {
    if reply.ok() {
        Ok(())
    } else {
        Err(status_error(what, reply.status))
    }
}

fn status_error(what: &str, status: u16) -> AuthError {
    if status >= 500 {
        AuthError::ServerError(format!("{what} returned {status}"))
    } else {
        AuthError::Unknown(format!("{what} returned {status}"))
    }
}

fn broker_status_error(status: u16) -> AuthError {
    if status >= 500 {
        AuthError::ServerError(format!("broker returned status {status}"))
    } else {
        AuthError::BrokerError(format!("broker returned status {status}"))
    }
}

fn parse_token_response(
    reply: &HttpReply,
    grant: Grant,
    broker: bool,
) -> Result<TokenResponse, AuthError> {
    let source = if broker { "broker" } else { "token endpoint" };
    if reply.status >= 500 {
        return Err(AuthError::ServerError(format!(
            "{source} returned {}",
            reply.status
        )));
    }
    let failed = |message: String| {
        if broker {
            AuthError::BrokerError(message)
        } else {
            AuthError::Unknown(message)
        }
    };
    let body: Value = serde_json::from_str(&reply.body)
        .map_err(|_| failed(format!("{source} returned {} and no JSON", reply.status)))?;
    let text = |name: &str, alias: &str| {
        body.get(name)
            .or_else(|| body.get(alias))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let access_token = text("access_token", "accessToken");
    if !reply.ok() || access_token.is_none() {
        let code = body.get("error").and_then(Value::as_str);
        let description = body
            .get("error_description")
            .and_then(Value::as_str)
            .unwrap_or_default();
        return Err(match (code, grant) {
            (Some("invalid_grant"), Grant::Code) if description.contains("expired") => {
                AuthError::ExpiredCode
            }
            (Some("invalid_grant"), _) => AuthError::InvalidGrant,
            (Some("access_denied"), _) => AuthError::AccessDenied,
            (Some(code), _) => failed(format!("{source} error {code}: {description}")),
            (None, _) if !reply.ok() => {
                failed(format!("{source} returned status {}", reply.status))
            }
            (None, _) => failed("token response has no access_token".to_owned()),
        });
    }
    Ok(TokenResponse {
        access_token: access_token.unwrap_or_default(),
        refresh_token: text("refresh_token", "refreshToken"),
        id_token: text("id_token", "idToken"),
        expires_in: body
            .get("expires_in")
            .or_else(|| body.get("expiresIn"))
            .and_then(Value::as_i64),
        scope: text("scope", "scope"),
    })
}

#[cfg(test)]
mod tests {
    use super::broker_endpoints;

    #[test]
    fn a_broker_url_names_the_token_and_revoke_routes() {
        for (broker, token, revoke) in [
            (
                "https://b.test",
                "https://b.test/token",
                "https://b.test/revoke",
            ),
            (
                "https://b.test/",
                "https://b.test/token",
                "https://b.test/revoke",
            ),
            (
                "https://b.test/auth/token",
                "https://b.test/auth/token",
                "https://b.test/auth/revoke",
            ),
            (
                "https://b.test/oauth",
                "https://b.test/oauth",
                "https://b.test/oauth",
            ),
        ] {
            assert_eq!(
                broker_endpoints(broker),
                (token.to_owned(), revoke.to_owned()),
                "{broker}"
            );
        }
    }
}
