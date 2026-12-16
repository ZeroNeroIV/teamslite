use serde_json::{Value, json};
use session::trusted_url::may_carry_credentials;
use session::{ApiResponse, App, Request, Scope, Session};

use crate::error::{Error, Result};

pub const CSA_RESOURCE: &str = "https://chatsvcagg.teams.microsoft.com";
pub const CSA_SCOPE: &str = "user_impersonation";

pub trait CsaTransport {
    fn send(&self, request: Request) -> impl std::future::Future<Output = Result<ApiResponse>>;
}

pub struct SessionTransport {
    session: Session,
    scope: Scope,
}

impl SessionTransport {
    pub fn new(session: &Session) -> Self {
        SessionTransport::with_scope(session, Scope::new(CSA_RESOURCE, CSA_SCOPE))
    }

    pub fn with_scope(session: &Session, scope: Scope) -> Self {
        SessionTransport {
            session: session.clone(),
            scope,
        }
    }
}

impl CsaTransport for SessionTransport {
    async fn send(&self, request: Request) -> Result<ApiResponse> {
        let mut answers = self.session.batch(&[request], &self.scope).await?;
        Ok(answers.remove(0))
    }
}

const SKYPE_FETCH_BODY: &str = concat!(
    include_str!("../../assets/skype_token.js"),
    include_str!("../../assets/csa_skype_fetch.js")
);

/// Teams sends the skype token and the chat service endpoint next to the CSA bearer on the pinned post routes.
pub struct SkypeTokenTransport {
    session: Session,
    scope: Scope,
}

impl SkypeTokenTransport {
    pub fn new(session: &Session) -> Self {
        SkypeTokenTransport {
            session: session.clone(),
            scope: Scope::new(CSA_RESOURCE, CSA_SCOPE),
        }
    }
}

pub fn skype_fetch_args(request: &Request) -> Value {
    let mut headers: serde_json::Map<String, Value> = request
        .headers
        .iter()
        .map(|(name, value)| (name.clone(), Value::String(value.clone())))
        .collect();
    // Match session WireRequest: JSON bodies need Content-Type or MT returns 415.
    if request.body.is_some()
        && !headers
            .keys()
            .any(|name| name.eq_ignore_ascii_case("Content-Type"))
    {
        headers.insert(
            "Content-Type".into(),
            Value::String("application/json".into()),
        );
    }
    json!({
        "method": request.method.as_str(),
        "url": request.url,
        "headers": headers,
        "body": request.body,
    })
}

pub fn skype_fetch_answer(answer: Value) -> ApiResponse {
    ApiResponse {
        status: answer
            .get("status")
            .and_then(Value::as_u64)
            .and_then(|status| u16::try_from(status).ok())
            .unwrap_or(0),
        retry_after: answer
            .get("retryAfter")
            .and_then(Value::as_str)
            .map(str::to_owned),
        body: answer.get("body").cloned().unwrap_or(Value::Null),
    }
}

impl CsaTransport for SkypeTokenTransport {
    async fn send(&self, request: Request) -> Result<ApiResponse> {
        if !may_carry_credentials(&request.url) {
            return Err(Error::UnexpectedAnswer(format!(
                "refusing skype token request to {}",
                request.url
            )));
        }
        if !self.session.supports_cdp() {
            let csa_token = self
                .session
                .access_token(App::Teams, &self.scope, false)
                .await?;
            let auth = crate::ams::native_skype_token(&self.session).await?;
            session::ensure_crypto_provider();
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .map_err(|e| {
                    Error::UnexpectedAnswer(format!("skype transport client build failed: {e}"))
                })?;
            let method = match request.method {
                session::Method::Get => reqwest::Method::GET,
                session::Method::Post => reqwest::Method::POST,
                session::Method::Put => reqwest::Method::PUT,
                session::Method::Delete => reqwest::Method::DELETE,
                session::Method::Patch => reqwest::Method::PATCH,
            };
            let mut req = client
                .request(method, &request.url)
                .bearer_auth(csa_token)
                .header("x-skypetoken", auth.skype_token.as_str());
            if let Some(chat_service) = auth.chat_service.as_deref() {
                req = req.header("x-csendpoint", chat_service);
            }
            for (name, value) in &request.headers {
                req = req.header(name, value);
            }
            if let Some(body) = request.body {
                if !request
                    .headers
                    .iter()
                    .any(|(name, _)| name.eq_ignore_ascii_case("Content-Type"))
                {
                    req = req.header(reqwest::header::CONTENT_TYPE, "application/json");
                }
                req = req.body(body.to_string());
            }
            let resp = req.send().await.map_err(|e| {
                Error::UnexpectedAnswer(format!("skype transport send failed: {e}"))
            })?;
            let status = resp.status().as_u16();
            let retry_after = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let text = resp.text().await.unwrap_or_default();
            let body = if text.is_empty() {
                Value::Null
            } else {
                serde_json::from_str(&text).unwrap_or(Value::String(text))
            };
            return Ok(ApiResponse {
                status,
                retry_after,
                body,
            });
        }
        let answer = self
            .session
            .run_with_token(
                App::Teams,
                &self.scope,
                SKYPE_FETCH_BODY,
                &skype_fetch_args(&request),
                false,
            )
            .await?;
        Ok(skype_fetch_answer(answer))
    }
}

#[cfg(test)]
mod tests {
    use session::Method;

    use super::*;

    #[test]
    fn skype_fetch_args_carry_method_url_headers_and_body() {
        let mut request = Request::delete("https://csa/pin");
        request
            .headers
            .push(("x-ms-continuation".to_owned(), "next".to_owned()));
        assert_eq!(
            skype_fetch_args(&request),
            json!({
                "method": "DELETE",
                "url": "https://csa/pin",
                "headers": {"x-ms-continuation": "next"},
                "body": null,
            })
        );
        let post = Request {
            method: Method::Post,
            ..Request::get("https://csa/pin")
        };
        assert_eq!(skype_fetch_args(&post)["method"], "POST");
        let with_body = Request::with_body(Method::Post, "https://csa/pin", json!({"a": 1}));
        assert_eq!(
            skype_fetch_args(&with_body)["headers"]["Content-Type"],
            "application/json"
        );
    }

    #[test]
    fn page_answers_become_api_responses() {
        let answer = skype_fetch_answer(json!({"status": 204, "retryAfter": null, "body": null}));
        assert_eq!(answer.status, 204);
        assert!(answer.is_success());
        let failed = skype_fetch_answer(json!({"status": 0, "body": "authz_http_401"}));
        assert!(!failed.is_success());
        assert_eq!(failed.body, json!("authz_http_401"));
    }
}
