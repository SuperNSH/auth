#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    #[error("the user denied the request")]
    AccessDenied,
    #[error("the callback state does not match the authorize request")]
    StateMismatch,
    #[error("the id token nonce does not match the authorize request")]
    NonceMismatch,
    #[error("the authorization code expired or was already used")]
    ExpiredCode,
    #[error("the refresh token grant is no longer valid")]
    InvalidGrant,
    #[error("network error: {0}")]
    Network(String),
    #[error("server error: {0}")]
    ServerError(String),
    #[error("the token broker failed: {0}")]
    BrokerError(String),
    #[error("the session store failed: {0}")]
    StoreError(String),
    #[error("no launcher available to open the authorize URL")]
    NoLauncher,
    #[error("the sign-in did not finish in time")]
    Timeout,
    #[error("{0}")]
    Unknown(String),
}

impl AuthError {
    pub fn is_retryable(&self) -> bool {
        matches!(self, AuthError::Network(_) | AuthError::ServerError(_))
    }

    pub fn code(&self) -> &'static str {
        match self {
            AuthError::AccessDenied => "access_denied",
            AuthError::StateMismatch => "state_mismatch",
            AuthError::NonceMismatch => "nonce_mismatch",
            AuthError::ExpiredCode => "expired_code",
            AuthError::InvalidGrant => "invalid_grant",
            AuthError::Network(_) => "network",
            AuthError::ServerError(_) => "server_error",
            AuthError::BrokerError(_) => "broker_error",
            AuthError::StoreError(_) => "store_error",
            AuthError::NoLauncher => "no_launcher",
            AuthError::Timeout => "timeout",
            AuthError::Unknown(_) => "unknown",
        }
    }
}
