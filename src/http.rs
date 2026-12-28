use crate::error::AuthError;
use std::future::Future;
use std::pin::Pin;

#[cfg(not(target_arch = "wasm32"))]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

#[cfg(not(target_arch = "wasm32"))]
pub type DefaultHttp = ReqwestHttp;
#[cfg(target_arch = "wasm32")]
pub type DefaultHttp = FetchHttp;

pub const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct HttpReply {
    pub status: u16,
    pub body: String,
}

impl HttpReply {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

pub trait Http: Send + Sync + 'static {
    fn post_form<'a>(
        &'a self,
        url: &'a str,
        form: &'a [(&'a str, String)],
        bearer: Option<&'a str>,
    ) -> BoxFuture<'a, Result<HttpReply, AuthError>>;

    fn get_json<'a>(
        &'a self,
        url: &'a str,
        bearer: Option<&'a str>,
    ) -> BoxFuture<'a, Result<HttpReply, AuthError>>;

    fn post_json<'a>(
        &'a self,
        url: &'a str,
        body: &'a serde_json::Value,
        bearer: Option<&'a str>,
    ) -> BoxFuture<'a, Result<HttpReply, AuthError>>;

    fn delete<'a>(
        &'a self,
        url: &'a str,
        bearer: &'a str,
    ) -> BoxFuture<'a, Result<HttpReply, AuthError>>;
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
pub struct ReqwestHttp {
    client: reqwest::Client,
}

#[cfg(not(target_arch = "wasm32"))]
impl ReqwestHttp {
    pub fn new() -> Result<Self, AuthError> {
        Self::with_timeout(REQUEST_TIMEOUT)
    }

    pub fn with_timeout(timeout: std::time::Duration) -> Result<Self, AuthError> {
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .user_agent(concat!("nsh-auth/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(timeout)
            .timeout(timeout)
            .build()
            .map_err(|e| AuthError::Network(e.to_string()))?;
        Ok(Self { client })
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn network(error: reqwest::Error) -> AuthError {
    AuthError::Network(error.to_string())
}

#[cfg(not(target_arch = "wasm32"))]
impl ReqwestHttp {
    async fn reply(&self, request: reqwest::RequestBuilder) -> Result<HttpReply, AuthError> {
        let response = request.send().await.map_err(network)?;
        let status = response.status().as_u16();
        let body = response.text().await.map_err(network)?;
        Ok(HttpReply { status, body })
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Http for ReqwestHttp {
    fn post_form<'a>(
        &'a self,
        url: &'a str,
        form: &'a [(&'a str, String)],
        bearer: Option<&'a str>,
    ) -> BoxFuture<'a, Result<HttpReply, AuthError>> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form.iter().map(|(k, v)| (*k, v.as_str())))
            .finish();
        Box::pin(async move {
            let mut request = self
                .client
                .post(url)
                .header("accept", "application/json")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(body);
            if let Some(token) = bearer {
                request = request.bearer_auth(token);
            }
            self.reply(request).await
        })
    }

    fn get_json<'a>(
        &'a self,
        url: &'a str,
        bearer: Option<&'a str>,
    ) -> BoxFuture<'a, Result<HttpReply, AuthError>> {
        Box::pin(async move {
            let mut request = self.client.get(url).header("accept", "application/json");
            if let Some(token) = bearer {
                request = request.bearer_auth(token);
            }
            self.reply(request).await
        })
    }

    fn post_json<'a>(
        &'a self,
        url: &'a str,
        body: &'a serde_json::Value,
        bearer: Option<&'a str>,
    ) -> BoxFuture<'a, Result<HttpReply, AuthError>> {
        Box::pin(async move {
            let mut request = self
                .client
                .post(url)
                .header("accept", "application/json")
                .json(body);
            if let Some(token) = bearer {
                request = request.bearer_auth(token);
            }
            self.reply(request).await
        })
    }

    fn delete<'a>(
        &'a self,
        url: &'a str,
        bearer: &'a str,
    ) -> BoxFuture<'a, Result<HttpReply, AuthError>> {
        Box::pin(async move {
            let request = self
                .client
                .delete(url)
                .header("accept", "application/json")
                .bearer_auth(bearer);
            self.reply(request).await
        })
    }
}

#[cfg(target_arch = "wasm32")]
pub use fetch::FetchHttp;

#[cfg(target_arch = "wasm32")]
mod fetch {
    use super::{BoxFuture, Http, HttpReply, REQUEST_TIMEOUT};
    use crate::error::AuthError;
    use wasm_bindgen::{JsCast, JsValue};
    use wasm_bindgen_futures::JsFuture;

    #[derive(Debug, Clone, Copy, Default)]
    pub struct FetchHttp;

    impl FetchHttp {
        pub fn new() -> Result<Self, AuthError> {
            Ok(Self)
        }
    }

    fn network(error: JsValue) -> AuthError {
        let message = js_sys::Reflect::get(&error, &JsValue::from_str("message"))
            .ok()
            .and_then(|m| m.as_string())
            .unwrap_or_else(|| "the request failed".to_owned());
        AuthError::Network(message)
    }

    async fn send(
        method: &str,
        url: &str,
        content_type: Option<&str>,
        body: Option<String>,
        bearer: Option<&str>,
    ) -> Result<HttpReply, AuthError> {
        let init = web_sys::RequestInit::new();
        init.set_method(method);
        init.set_signal(Some(&web_sys::AbortSignal::timeout_with_u32(
            REQUEST_TIMEOUT.as_millis() as u32,
        )));
        if let Some(body) = body {
            init.set_body(&JsValue::from_str(&body));
        }
        let request = web_sys::Request::new_with_str_and_init(url, &init).map_err(network)?;
        let headers = request.headers();
        headers.set("accept", "application/json").map_err(network)?;
        if let Some(content_type) = content_type {
            headers.set("content-type", content_type).map_err(network)?;
        }
        if let Some(token) = bearer {
            headers
                .set("authorization", &format!("Bearer {token}"))
                .map_err(network)?;
        }
        let global = js_sys::global();
        let fetch: js_sys::Function = js_sys::Reflect::get(&global, &JsValue::from_str("fetch"))
            .map_err(network)?
            .dyn_into()
            .map_err(network)?;
        let promise: js_sys::Promise = fetch
            .call1(&global, &request)
            .map_err(network)?
            .dyn_into()
            .map_err(network)?;
        let response: web_sys::Response = JsFuture::from(promise)
            .await
            .map_err(network)?
            .dyn_into()
            .map_err(network)?;
        let text = JsFuture::from(response.text().map_err(network)?)
            .await
            .map_err(network)?;
        Ok(HttpReply {
            status: response.status(),
            body: text.as_string().unwrap_or_default(),
        })
    }

    impl Http for FetchHttp {
        fn post_form<'a>(
            &'a self,
            url: &'a str,
            form: &'a [(&'a str, String)],
            bearer: Option<&'a str>,
        ) -> BoxFuture<'a, Result<HttpReply, AuthError>> {
            let body = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(form.iter().map(|(k, v)| (*k, v.as_str())))
                .finish();
            Box::pin(send(
                "POST",
                url,
                Some("application/x-www-form-urlencoded"),
                Some(body),
                bearer,
            ))
        }

        fn get_json<'a>(
            &'a self,
            url: &'a str,
            bearer: Option<&'a str>,
        ) -> BoxFuture<'a, Result<HttpReply, AuthError>> {
            Box::pin(send("GET", url, None, None, bearer))
        }

        fn post_json<'a>(
            &'a self,
            url: &'a str,
            body: &'a serde_json::Value,
            bearer: Option<&'a str>,
        ) -> BoxFuture<'a, Result<HttpReply, AuthError>> {
            Box::pin(send(
                "POST",
                url,
                Some("application/json"),
                Some(body.to_string()),
                bearer,
            ))
        }

        fn delete<'a>(
            &'a self,
            url: &'a str,
            bearer: &'a str,
        ) -> BoxFuture<'a, Result<HttpReply, AuthError>> {
            Box::pin(send("DELETE", url, None, None, Some(bearer)))
        }
    }
}
