use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use runtime_host::{
    InteractiveAuthState, OriginDecision, OriginPolicy, PolicyCookie, SameSitePolicy,
};
use thiserror::Error;
use url::Url;

use crate::cookies::CookieJar;

pub const MAX_REDIRECTS: usize = 10;
pub const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("HTTP client build/request error: {0}")]
    Client(String),
    #[error("invalid redirect URL: {0}")]
    InvalidUrl(#[from] url::ParseError),
    #[error("origin or redirect target denied by policy: {0}")]
    RedirectDenied(String),
    #[error("too many redirects (>{MAX_REDIRECTS})")]
    TooManyRedirects,
    #[error("redirect response missing Location header")]
    MissingLocation,
    #[error("HTTP response exceeds {MAX_RESPONSE_BYTES} byte limit")]
    BodyTooLarge,
}

impl From<reqwest::Error> for NetError {
    fn from(err: reqwest::Error) -> Self {
        let mut chain = vec![err.to_string()];
        let mut source = std::error::Error::source(&err);
        while let Some(cause) = source {
            chain.push(cause.to_string());
            source = cause.source();
        }
        NetError::Client(chain.join(": "))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub final_url: Url,
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

/// Parses a `Set-Cookie` header for an HTTPS origin, rejecting any cookie
/// missing the `Secure` attribute or with an empty name.
pub fn parse_set_cookie(header: &str, origin: &Url) -> Option<PolicyCookie> {
    if origin.scheme() != "https" {
        return None;
    }
    let mut parts = header.split(';');
    let name_val = parts.next()?.trim();
    let (name, value) = name_val.split_once('=')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let mut domain = origin.host_str()?.to_ascii_lowercase();
    let mut path = "/".to_owned();
    let mut secure = false;
    let mut http_only = false;
    let mut same_site = SameSitePolicy::Lax;
    let mut expires_unix = None;

    for attr in parts {
        let attr = attr.trim();
        if attr.eq_ignore_ascii_case("secure") {
            secure = true;
        } else if attr.eq_ignore_ascii_case("httponly") {
            http_only = true;
        } else if let Some((k, v)) = attr.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("domain") && !v.is_empty() {
                domain = v.trim_start_matches('.').to_ascii_lowercase();
            } else if k.eq_ignore_ascii_case("path") && !v.is_empty() {
                path = v.to_owned();
            } else if k.eq_ignore_ascii_case("samesite") {
                if v.eq_ignore_ascii_case("strict") {
                    same_site = SameSitePolicy::Strict;
                } else if v.eq_ignore_ascii_case("none") {
                    same_site = SameSitePolicy::None;
                } else {
                    same_site = SameSitePolicy::Lax;
                }
            } else if k.eq_ignore_ascii_case("max-age")
                && let Ok(secs) = v.parse::<i64>()
            {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                expires_unix = Some(now + secs);
            }
        }
    }

    if !secure {
        return None;
    }

    Some(PolicyCookie {
        name: name.to_owned(),
        value: value.trim().to_owned(),
        domain,
        path,
        secure,
        http_only,
        same_site,
        expires_unix,
    })
}

/// Allowlisted `rustls` HTTPS client for `teamslite-runtime` with manual
/// redirect-hop policy enforcement (never auto-follows redirects).
pub struct RuntimeHttpClient {
    client: reqwest::Client,
}

impl RuntimeHttpClient {
    pub fn new(timeout: Duration) -> Result<Self, NetError> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self { client })
    }

    pub fn inner(&self) -> &reqwest::Client {
        &self.client
    }

    /// Executes an HTTPS GET, validating `start_url` and every redirect hop
    /// against `OriginPolicy`, attaching/storing cookies in `cookies`, and
    /// enforcing `MAX_REDIRECTS` and `MAX_RESPONSE_BYTES`.
    pub async fn fetch_get_following_policy(
        &self,
        start_url: &Url,
        cookies: &mut CookieJar,
        policy: &OriginPolicy,
        auth: &mut InteractiveAuthState,
    ) -> Result<HttpResponse, NetError> {
        if policy.check_url(start_url, Some(auth)) == OriginDecision::Denied {
            return Err(NetError::RedirectDenied(
                start_url.origin().ascii_serialization(),
            ));
        }

        let mut current = start_url.clone();
        for _ in 0..=MAX_REDIRECTS {
            let mut req = self.client.get(current.clone());
            let jar_cookies = cookies.get_for_origin(&current, true);
            if !jar_cookies.is_empty() {
                let header_val = jar_cookies
                    .into_iter()
                    .map(|c| format!("{}={}", c.name, c.value))
                    .collect::<Vec<_>>()
                    .join("; ");
                req = req.header(reqwest::header::COOKIE, header_val);
            }

            let resp = req.send().await?;
            for set_cookie in resp.headers().get_all(reqwest::header::SET_COOKIE) {
                if let Ok(raw) = set_cookie.to_str()
                    && let Some(parsed) = parse_set_cookie(raw, &current)
                {
                    cookies.set(parsed, Some(&current));
                }
            }

            let status = resp.status();
            if status.is_redirection() {
                let location = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or(NetError::MissingLocation)?;
                current = validate_redirect_hop(&current, location, policy, auth)?;
                continue;
            }

            let content_type = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let bytes = resp.bytes().await?;
            if bytes.len() > MAX_RESPONSE_BYTES {
                return Err(NetError::BodyTooLarge);
            }
            return Ok(HttpResponse {
                final_url: current,
                status: status.as_u16(),
                content_type,
                body: bytes.to_vec(),
            });
        }

        Err(NetError::TooManyRedirects)
    }

    /// Executes an HTTPS POST (`application/x-www-form-urlencoded`), validating
    /// `start_url` and every redirect hop against `OriginPolicy`.
    pub async fn fetch_post_form_following_policy(
        &self,
        start_url: &Url,
        fields: &[(String, String)],
        cookies: &mut CookieJar,
        policy: &OriginPolicy,
        auth: &mut InteractiveAuthState,
    ) -> Result<HttpResponse, NetError> {
        if policy.check_url(start_url, Some(auth)) == OriginDecision::Denied {
            return Err(NetError::RedirectDenied(
                start_url.origin().ascii_serialization(),
            ));
        }

        let mut current = start_url.clone();
        let mut is_post = true;
        for _ in 0..=MAX_REDIRECTS {
            let mut req = if is_post {
                self.client.post(current.clone()).form(fields)
            } else {
                self.client.get(current.clone())
            };
            let jar_cookies = cookies.get_for_origin(&current, true);
            if !jar_cookies.is_empty() {
                let header_val = jar_cookies
                    .into_iter()
                    .map(|c| format!("{}={}", c.name, c.value))
                    .collect::<Vec<_>>()
                    .join("; ");
                req = req.header(reqwest::header::COOKIE, header_val);
            }

            let resp = req.send().await?;
            for set_cookie in resp.headers().get_all(reqwest::header::SET_COOKIE) {
                if let Ok(raw) = set_cookie.to_str()
                    && let Some(parsed) = parse_set_cookie(raw, &current)
                {
                    cookies.set(parsed, Some(&current));
                }
            }

            let status = resp.status();
            if status.is_redirection() {
                let location = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or(NetError::MissingLocation)?;
                current = validate_redirect_hop(&current, location, policy, auth)?;
                if matches!(status.as_u16(), 301..=303) {
                    is_post = false;
                }
                continue;
            }

            let content_type = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let bytes = resp.bytes().await?;
            if bytes.len() > MAX_RESPONSE_BYTES {
                return Err(NetError::BodyTooLarge);
            }
            return Ok(HttpResponse {
                final_url: current,
                status: status.as_u16(),
                content_type,
                body: bytes.to_vec(),
            });
        }

        Err(NetError::TooManyRedirects)
    }
}

/// Blocking `HttpFetcher` backed by `RuntimeHttpClient` (`rustls`) and a
/// single-threaded Tokio runtime for out-of-process `teamslite-runtime`.
pub struct BlockingRuntimeHttpClient {
    client: RuntimeHttpClient,
    rt: tokio::runtime::Runtime,
}

impl BlockingRuntimeHttpClient {
    pub fn new(timeout: Duration) -> Result<Self, NetError> {
        let client = RuntimeHttpClient::new(timeout)?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| NetError::RedirectDenied(format!("tokio runtime init failed: {e}")))?;
        Ok(Self { client, rt })
    }
}

impl HttpFetcher for BlockingRuntimeHttpClient {
    fn fetch_get(
        &self,
        url: &Url,
        cookies: &mut CookieJar,
        policy: &OriginPolicy,
        auth: &mut InteractiveAuthState,
    ) -> Result<HttpResponse, NetError> {
        self.rt.block_on(
            self.client
                .fetch_get_following_policy(url, cookies, policy, auth),
        )
    }

    fn fetch_post_form(
        &self,
        url: &Url,
        fields: &[(String, String)],
        cookies: &mut CookieJar,
        policy: &OriginPolicy,
        auth: &mut InteractiveAuthState,
    ) -> Result<HttpResponse, NetError> {
        self.rt.block_on(
            self.client
                .fetch_post_form_following_policy(url, fields, cookies, policy, auth),
        )
    }
}

/// Synchronous HTTP fetch abstraction used by `RuntimeWorker` so live `rustls`
/// and deterministic `MockHttpFetcher` tests share the same policy path.
pub trait HttpFetcher: Send {
    fn fetch_get(
        &self,
        url: &Url,
        cookies: &mut CookieJar,
        policy: &OriginPolicy,
        auth: &mut InteractiveAuthState,
    ) -> Result<HttpResponse, NetError>;

    fn fetch_post_form(
        &self,
        url: &Url,
        fields: &[(String, String)],
        cookies: &mut CookieJar,
        policy: &OriginPolicy,
        auth: &mut InteractiveAuthState,
    ) -> Result<HttpResponse, NetError>;
}

#[derive(Debug, Clone)]
pub enum MockHttpStep {
    Redirect {
        location: String,
        set_cookies: Vec<String>,
    },
    Ok {
        content_type: String,
        body: Vec<u8>,
        set_cookies: Vec<String>,
    },
}

/// Deterministic in-memory `HttpFetcher` enforcing `OriginPolicy`,
/// `validate_redirect_hop`, `MAX_REDIRECTS`, `parse_set_cookie`, and `MAX_RESPONSE_BYTES`.
#[derive(Debug, Default, Clone)]
pub struct MockHttpFetcher {
    routes: HashMap<String, MockHttpStep>,
    post_routes: HashMap<String, MockHttpStep>,
}

impl MockHttpFetcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, url: impl Into<String>, step: MockHttpStep) {
        self.routes.insert(url.into(), step);
    }

    pub fn insert_post(&mut self, url: impl Into<String>, step: MockHttpStep) {
        self.post_routes.insert(url.into(), step);
    }

    fn run_mock_chain(
        &self,
        start_url: &Url,
        first_is_post: bool,
        cookies: &mut CookieJar,
        policy: &OriginPolicy,
        auth: &mut InteractiveAuthState,
    ) -> Result<HttpResponse, NetError> {
        if policy.check_url(start_url, Some(auth)) == OriginDecision::Denied {
            return Err(NetError::RedirectDenied(
                start_url.origin().ascii_serialization(),
            ));
        }

        let mut current = start_url.clone();
        let mut use_post = first_is_post;
        for _ in 0..=MAX_REDIRECTS {
            let table = if use_post {
                &self.post_routes
            } else {
                &self.routes
            };
            let step = table.get(current.as_str()).ok_or_else(|| {
                NetError::RedirectDenied(format!("unmocked route: {}", current.as_str()))
            })?;
            use_post = false;
            match step {
                MockHttpStep::Redirect {
                    location,
                    set_cookies,
                } => {
                    for raw in set_cookies {
                        if let Some(parsed) = parse_set_cookie(raw, &current) {
                            cookies.set(parsed, Some(&current));
                        }
                    }
                    current = validate_redirect_hop(&current, location, policy, auth)?;
                }
                MockHttpStep::Ok {
                    content_type,
                    body,
                    set_cookies,
                } => {
                    if body.len() > MAX_RESPONSE_BYTES {
                        return Err(NetError::BodyTooLarge);
                    }
                    for raw in set_cookies {
                        if let Some(parsed) = parse_set_cookie(raw, &current) {
                            cookies.set(parsed, Some(&current));
                        }
                    }
                    return Ok(HttpResponse {
                        final_url: current,
                        status: 200,
                        content_type: Some(content_type.clone()),
                        body: body.clone(),
                    });
                }
            }
        }
        Err(NetError::TooManyRedirects)
    }
}

impl HttpFetcher for MockHttpFetcher {
    fn fetch_get(
        &self,
        start_url: &Url,
        cookies: &mut CookieJar,
        policy: &OriginPolicy,
        auth: &mut InteractiveAuthState,
    ) -> Result<HttpResponse, NetError> {
        self.run_mock_chain(start_url, false, cookies, policy, auth)
    }

    fn fetch_post_form(
        &self,
        start_url: &Url,
        _fields: &[(String, String)],
        cookies: &mut CookieJar,
        policy: &OriginPolicy,
        auth: &mut InteractiveAuthState,
    ) -> Result<HttpResponse, NetError> {
        self.run_mock_chain(start_url, true, cookies, policy, auth)
    }
}

/// Validates every redirect hop against `OriginPolicy`, allowing gated
/// federated IdP hops initiated from `login.microsoftonline.com` and rejecting
/// HTTPS->HTTP downgrades or arbitrary external origins.
pub fn validate_redirect_hop(
    current: &Url,
    location: &str,
    policy: &OriginPolicy,
    auth: &mut InteractiveAuthState,
) -> Result<Url, NetError> {
    let next = current.join(location)?;
    if policy.check_url(&next, Some(auth)) != OriginDecision::Denied {
        return Ok(next);
    }
    if auth.begin_federated_redirect(current, &next)
        && policy.check_url(&next, Some(auth)) != OriginDecision::Denied
    {
        return Ok(next);
    }
    Err(NetError::RedirectDenied(
        next.origin().ascii_serialization(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_hop_enforces_allowlist_and_federated_idp_gate() {
        let policy = OriginPolicy;
        let mut auth = InteractiveAuthState::default();
        let ms = Url::parse("https://login.microsoftonline.com/common/oauth2/authorize").unwrap();

        let teams =
            validate_redirect_hop(&ms, "https://teams.cloud.microsoft/v2/", &policy, &mut auth)
                .unwrap();
        assert_eq!(teams.host_str(), Some("teams.cloud.microsoft"));

        let idp = validate_redirect_hop(
            &ms,
            "https://sso.contoso.example/adfs/ls",
            &policy,
            &mut auth,
        )
        .unwrap();
        assert_eq!(idp.host_str(), Some("sso.contoso.example"));

        assert!(matches!(
            validate_redirect_hop(&ms, "http://teams.cloud.microsoft/", &policy, &mut auth),
            Err(NetError::RedirectDenied(_))
        ));

        assert!(matches!(
            validate_redirect_hop(&teams, "https://evil.example/", &policy, &mut auth),
            Err(NetError::RedirectDenied(_))
        ));
    }

    #[test]
    fn parse_set_cookie_requires_secure_and_parses_attributes() {
        let origin = Url::parse("https://login.microsoftonline.com/common/login").unwrap();
        let parsed = parse_set_cookie(
            "ESTSAUTH=tok123; Domain=.login.microsoftonline.com; Path=/; Secure; HttpOnly; SameSite=None; Max-Age=3600",
            &origin,
        )
        .unwrap();
        assert_eq!(parsed.name, "ESTSAUTH");
        assert_eq!(parsed.domain, "login.microsoftonline.com");
        assert!(parsed.secure);
        assert!(parsed.http_only);
        assert_eq!(parsed.same_site, SameSitePolicy::None);
        assert!(parsed.expires_unix.is_some());

        // Missing Secure attribute is rejected.
        assert!(parse_set_cookie("ESTSAUTH=tok123; Path=/; HttpOnly", &origin).is_none());
    }

    #[tokio::test]
    async fn fetch_rejects_disallowed_start_url_without_network_io() {
        let client = RuntimeHttpClient::new(Duration::from_secs(5)).unwrap();
        let mut jar = CookieJar::default();
        let policy = OriginPolicy;
        let mut auth = InteractiveAuthState::default();
        let bad = Url::parse("https://evil.example/").unwrap();
        assert!(matches!(
            client
                .fetch_get_following_policy(&bad, &mut jar, &policy, &mut auth)
                .await,
            Err(NetError::RedirectDenied(_))
        ));
    }

    #[test]
    fn blocking_client_rejects_disallowed_start_url_without_network_io() {
        let client = BlockingRuntimeHttpClient::new(Duration::from_secs(5)).unwrap();
        let mut jar = CookieJar::default();
        let policy = OriginPolicy;
        let mut auth = InteractiveAuthState::default();
        let bad = Url::parse("http://teams.cloud.microsoft/").unwrap();
        assert!(matches!(
            client.fetch_get(&bad, &mut jar, &policy, &mut auth),
            Err(NetError::RedirectDenied(_))
        ));
    }

    #[test]
    fn builds_rustls_client_without_error() {
        assert!(RuntimeHttpClient::new(Duration::from_secs(10)).is_ok());
    }
}
