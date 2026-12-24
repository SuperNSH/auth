use std::sync::Arc;
use nsh_auth::{
    Auth, AuthConfig, MemoryStore,
    ProviderId, ReqwestHttp, SystemClock,
};

pub async fn sign_in(
    callback_url: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = AuthConfig::for_provider(ProviderId::Google)
        .client_id("client-id.apps.googleusercontent.com")
        .redirect_uri("com.example.app://callback");
    let auth = Auth::new(
        config,
        Arc::new(MemoryStore::new()),
        Arc::new(SystemClock),
        Arc::new(ReqwestHttp::new()?),
    );
    let _req = auth.authorize_request(ProviderId::Google)?;
    let _session = auth
        .complete(ProviderId::Google, callback_url)
        .await?;
    Ok(())
}
