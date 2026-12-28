use crate::error::AuthError;
use crate::http::Http;
use crate::provider::AuthConfig;

fn secure(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|parsed| match parsed.scheme() {
        "https" => true,
        "http" => match parsed.host() {
            Some(url::Host::Ipv4(address)) => address.is_loopback(),
            Some(url::Host::Ipv6(address)) => address.is_loopback(),
            Some(url::Host::Domain(domain)) => domain == "localhost",
            None => false,
        },
        _ => false,
    })
}

pub(crate) async fn discover(
    http: &dyn Http,
    config: &AuthConfig,
) -> Result<AuthConfig, AuthError> {
    let issuer = config
        .issuer
        .clone()
        .ok_or_else(|| AuthError::Unknown("discovery needs an issuer".to_owned()))?;
    if !secure(&issuer) {
        return Err(AuthError::Unknown("the issuer must use https".to_owned()));
    }
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let reply = http.get_json(&url, None).await?;
    if reply.status >= 500 {
        return Err(AuthError::ServerError(format!(
            "discovery returned {}",
            reply.status
        )));
    }
    if !reply.ok() {
        return Err(AuthError::Unknown(format!(
            "discovery returned {}",
            reply.status
        )));
    }
    let document: serde_json::Value = serde_json::from_str(&reply.body)
        .map_err(|_| AuthError::Unknown("discovery did not return JSON".to_owned()))?;
    let field = |name: &str| -> Result<Option<String>, AuthError> {
        match document.get(name).and_then(|v| v.as_str()) {
            Some(value) if secure(value) => Ok(Some(value.to_owned())),
            Some(_) => Err(AuthError::Unknown(format!("discovery {name} is not https"))),
            None => Ok(None),
        }
    };
    let published =
        field("issuer")?.ok_or_else(|| AuthError::Unknown("discovery has no issuer".to_owned()))?;
    if published.trim_end_matches('/') != issuer.trim_end_matches('/') {
        return Err(AuthError::Unknown(
            "discovery issuer does not match the configured issuer".to_owned(),
        ));
    }
    let required = |name: &str| -> Result<String, AuthError> {
        field(name)?.ok_or_else(|| AuthError::Unknown(format!("discovery has no {name}")))
    };
    let mut resolved = config.clone();
    resolved.issuer = Some(published);
    if resolved.auth_url.is_empty() {
        resolved.auth_url = required("authorization_endpoint")?;
    }
    if resolved.token_url.is_empty() {
        resolved.token_url = required("token_endpoint")?;
    }
    if resolved.jwks_url.is_none() {
        resolved.jwks_url = Some(required("jwks_uri")?);
    }
    if resolved.userinfo_url.is_none() {
        resolved.userinfo_url = field("userinfo_endpoint")?;
    }
    if resolved.revoke_url.is_none() {
        resolved.revoke_url = field("revocation_endpoint")?;
    }
    Ok(resolved)
}
