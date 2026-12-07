use crate::error::AuthError;
use crate::http::{Http, HttpReply};
use crate::provider::{AuthConfig, ProviderId};
use crate::session::UserInfo;
use serde_json::json;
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

impl Transport {
    pub async fn exchange_code(
        &self,
        code: &str,
        verifier: Option<&str>,
    ) -> Result<TokenResponse, AuthError> {
        let mut form = vec![
            ("grant_type", "authorization_code".to_owned()),
            ("code", code.to_owned()),
            ("redirect_uri", self.config.redirect_uri.clone()),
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
        let reply = match &self.config.broker_url {
            Some(broker) => self.broker(broker, form).await?,
            None => {
                self.http
                    .post_form(&self.config.token_url, form, None)
                    .await?
            }
        };
        parse_token_response(&reply, grant)
    }

    async fn broker(&self, url: &str, form: &[(&str, String)]) -> Result<HttpReply, AuthError> {
        let mut body = json!({"provider": self.config.provider.as_str()});
        for (key, value) in form {
            body[*key] = json!(value);
        }
        let reply = self.http.post_json(url, &body, None).await?;
        if !reply.ok() {
            return Err(broker_status_error(reply.status));
        }
        Ok(reply)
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
        let value: serde_json::Value =
            serde_json::from_str(&reply.body).map_err(|e| AuthError::Unknown(e.to_string()))?;
        Ok(UserInfo::from_json(&value))
    }

    pub async fn jwks(&self) -> Result<serde_json::Value, AuthError> {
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

    pub async fn revoke(&self, token: &str) -> Result<(), AuthError> {
        if let Some(broker) = &self.config.broker_url {
            let body = json!({
                "provider": self.config.provider.as_str(),
                "grant_type": "revoke",
                "token": token,
            });
            let reply = self.http.post_json(broker, &body, None).await?;
            if !reply.ok() {
                return Err(broker_status_error(reply.status));
            }
            return Ok(());
        }
        let Some(url) = self.config.revoke_url.clone() else {
            return Ok(());
        };
        let reply = match self.config.provider {
            ProviderId::Facebook => self.http.delete(&url, token).await?,
            _ => {
                self.http
                    .post_form(&url, &[("token", token.to_owned())], None)
                    .await?
            }
        };
        if !reply.ok() {
            return Err(status_error("revoke", reply.status));
        }
        Ok(())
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

fn parse_token_response(reply: &HttpReply, grant: Grant) -> Result<TokenResponse, AuthError> {
    if reply.status >= 500 {
        return Err(AuthError::ServerError(format!(
            "token endpoint returned {}",
            reply.status
        )));
    }
    let body: serde_json::Value = serde_json::from_str(&reply.body).map_err(|_| {
        AuthError::Unknown(format!(
            "token endpoint returned {} and no JSON",
            reply.status
        ))
    })?;
    if !reply.ok() {
        let code = body
            .get("error")
            .and_then(|e| e.as_str())
            .unwrap_or("unknown");
        let description = body
            .get("error_description")
            .and_then(|d| d.as_str())
            .unwrap_or_default();
        return Err(match (code, grant) {
            ("invalid_grant", Grant::Refresh) => AuthError::InvalidGrant,
            ("invalid_grant", Grant::Code) => AuthError::ExpiredCode,
            _ => AuthError::Unknown(format!("token endpoint error {code}: {description}")),
        });
    }
    Ok(TokenResponse {
        access_token: body
            .get("access_token")
            .and_then(|t| t.as_str())
            .ok_or_else(|| AuthError::Unknown("token response has no access_token".to_owned()))?
            .to_owned(),
        refresh_token: body
            .get("refresh_token")
            .and_then(|t| t.as_str())
            .map(str::to_owned),
        id_token: body
            .get("id_token")
            .and_then(|t| t.as_str())
            .map(str::to_owned),
        expires_in: body.get("expires_in").and_then(|t| t.as_i64()),
        scope: body
            .get("scope")
            .and_then(|t| t.as_str())
            .map(str::to_owned),
    })
}
