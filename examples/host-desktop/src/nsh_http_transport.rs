use std::future::Future;
use std::sync::Arc;

use nsh_auth::{AuthError, BoxFuture, Http, HttpReply, ReqwestHttp};
use nsh_core::platform::{HttpBody, HttpCache};
use nsh_core::prelude::{HttpRequest, HttpResponse, spawn};
use nsh_http::Error as NshHttpError;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) enum TransportKind {
    #[default]
    Nsh,
    Reqwest,
}

pub(crate) fn parse_transport(name: &str) -> Option<TransportKind> {
    match name {
        "nsh" => Some(TransportKind::Nsh),
        "reqwest" => Some(TransportKind::Reqwest),
        _ => None,
    }
}

pub(crate) fn select(kind: TransportKind) -> Result<(Arc<dyn Http>, String), String> {
    match kind {
        TransportKind::Nsh => {
            let note = "transport: nsh-http over the platform fetch".to_owned();
            Ok((Arc::new(NshHttpTransport::new()), note))
        }
        TransportKind::Reqwest => {
            let note = "transport: reqwest (bypasses the platform transport)".to_owned();
            let http = ReqwestHttp::new().map_err(|error| error.to_string())?;
            Ok((Arc::new(http), note))
        }
    }
}

pub struct NshHttpTransport {
    client: nsh_http::HttpClient,
}

impl NshHttpTransport {
    pub fn new() -> Self {
        Self {
            client: nsh_http::HttpClient::builder().build(),
        }
    }
}

impl Default for NshHttpTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl NshHttpTransport {
    fn send(
        &self,
        request: HttpRequest,
    ) -> impl Future<Output = Result<HttpResponse, NshHttpError>> + Send {
        let client = self.client.clone();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        spawn(async move {
            let _ = sender.send(client.send_request(request).await);
        });
        async move {
            match receiver.await {
                Ok(outcome) => outcome,
                Err(_) => Err(NshHttpError::Network {
                    message: "the flow task ended before the request did".to_owned(),
                }),
            }
        }
    }
}

fn request(method: &str, url: &str, headers: Vec<(String, String)>, body: Vec<u8>) -> HttpRequest {
    HttpRequest {
        method: method.to_owned(),
        url: url.to_owned(),
        headers,
        body: if body.is_empty() {
            HttpBody::Empty
        } else {
            HttpBody::Bytes(body)
        },
        follow_redirects: true,
        cache: HttpCache::Default,
    }
}

fn bearer_headers(bearer: Option<&str>, base: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = base
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    if let Some(token) = bearer {
        headers.push(("authorization".to_owned(), format!("Bearer {token}")));
    }
    headers
}

fn into_reply(outcome: Result<HttpResponse, NshHttpError>) -> Result<HttpReply, AuthError> {
    match outcome {
        Ok(response) => Ok(HttpReply {
            status: response.status(),
            body: String::from_utf8_lossy(&response.body).into_owned(),
        }),
        Err(NshHttpError::HttpStatus { status, body, .. }) => Ok(HttpReply { status, body }),
        Err(NshHttpError::Network { message }) => Err(AuthError::Network(message)),
        Err(NshHttpError::Timeout) => Err(AuthError::Network(
            "timeout: the request passed its deadline".to_owned(),
        )),
        Err(NshHttpError::Cancelled) => Err(AuthError::Network(
            "cancelled: the request was aborted".to_owned(),
        )),
        Err(NshHttpError::RefusedByCapability { message }) => Err(AuthError::Unknown(format!(
            "refused by capability: {message}"
        ))),
        Err(NshHttpError::Decode { message, .. }) => {
            Err(AuthError::Unknown(format!("decode: {message}")))
        }
    }
}

impl Http for NshHttpTransport {
    fn post_form<'a>(
        &'a self,
        url: &'a str,
        form: &'a [(&'a str, String)],
        bearer: Option<&'a str>,
    ) -> BoxFuture<'a, Result<HttpReply, AuthError>> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form.iter().map(|(key, value)| (*key, value.as_str())))
            .finish();
        let headers = bearer_headers(
            bearer,
            &[
                ("accept", "application/json"),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
        );
        let url = url.to_owned();
        Box::pin(async move {
            let outcome = self
                .send(request("POST", &url, headers, body.into_bytes()))
                .await;
            into_reply(outcome)
        })
    }

    fn get_json<'a>(
        &'a self,
        url: &'a str,
        bearer: Option<&'a str>,
    ) -> BoxFuture<'a, Result<HttpReply, AuthError>> {
        let headers = bearer_headers(bearer, &[("accept", "application/json")]);
        let url = url.to_owned();
        Box::pin(async move {
            let outcome = self.send(request("GET", &url, headers, Vec::new())).await;
            into_reply(outcome)
        })
    }

    fn post_json<'a>(
        &'a self,
        url: &'a str,
        body: &'a serde_json::Value,
        bearer: Option<&'a str>,
    ) -> BoxFuture<'a, Result<HttpReply, AuthError>> {
        let headers = bearer_headers(bearer, &[("accept", "application/json")]);
        let body = body.to_string().into_bytes();
        let url = url.to_owned();
        Box::pin(async move {
            let outcome = self.send(request("POST", &url, headers, body)).await;
            into_reply(outcome)
        })
    }

    fn delete<'a>(
        &'a self,
        url: &'a str,
        bearer: &'a str,
    ) -> BoxFuture<'a, Result<HttpReply, AuthError>> {
        let headers = bearer_headers(Some(bearer), &[("accept", "application/json")]);
        let url = url.to_owned();
        Box::pin(async move {
            let outcome = self
                .send(request("DELETE", &url, headers, Vec::new()))
                .await;
            into_reply(outcome)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nsh_core::platform::HttpHead;

    fn response(status: u16) -> Result<HttpResponse, NshHttpError> {
        Ok(HttpResponse {
            head: HttpHead {
                status,
                headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                ..HttpHead::default()
            },
            body: br#"{"ok":true}"#.to_vec(),
        })
    }

    #[test]
    fn the_taxonomy_maps_case_by_case() {
        let cases: [(NshHttpError, AuthError); 5] = [
            (
                NshHttpError::Network {
                    message: "io: connection refused".to_owned(),
                },
                AuthError::Network("io: connection refused".to_owned()),
            ),
            (
                NshHttpError::Timeout,
                AuthError::Network("timeout: the request passed its deadline".to_owned()),
            ),
            (
                NshHttpError::Cancelled,
                AuthError::Network("cancelled: the request was aborted".to_owned()),
            ),
            (
                NshHttpError::RefusedByCapability {
                    message: "host is not granted".to_owned(),
                },
                AuthError::Unknown("refused by capability: host is not granted".to_owned()),
            ),
            (
                NshHttpError::Decode {
                    message: "expected value".to_owned(),
                    body: String::new(),
                },
                AuthError::Unknown("decode: expected value".to_owned()),
            ),
        ];
        for (error, expected) in cases {
            let mapped = into_reply(Err(error)).expect_err("a transport failure is an error");
            assert_eq!(mapped, expected);
        }
    }

    #[test]
    fn retryability_survives_the_mapping_where_it_should() {
        assert!(
            into_reply(Err(NshHttpError::Timeout))
                .unwrap_err()
                .is_retryable()
        );
        assert!(
            into_reply(Err(NshHttpError::Network {
                message: "offline".to_owned()
            }))
            .unwrap_err()
            .is_retryable()
        );
        assert!(
            !into_reply(Err(NshHttpError::RefusedByCapability {
                message: "no".to_owned()
            }))
            .unwrap_err()
            .is_retryable()
        );
    }

    #[test]
    fn a_status_is_a_reply_whatever_its_code_so_the_crate_classifies_it() {
        for status in [200_u16, 400, 500] {
            let outcome = into_reply(response(status));
            let reply = outcome.expect("a status is never a transport error");
            assert_eq!(reply.status, status);
            assert_eq!(reply.ok(), (200..300).contains(&status));
            assert_eq!(reply.body, r#"{"ok":true}"#);
        }
    }
}
