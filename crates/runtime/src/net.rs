use std::time::Duration;

use runtime_host::{InteractiveAuthState, OriginDecision, OriginPolicy};
use thiserror::Error;
use url::Url;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("HTTP client build error: {0}")]
    Client(#[from] reqwest::Error),
    #[error("invalid redirect URL: {0}")]
    InvalidUrl(#[from] url::ParseError),
    #[error("redirect target denied by origin policy: {0}")]
    RedirectDenied(String),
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

        // Allowed Microsoft redirect.
        let teams =
            validate_redirect_hop(&ms, "https://teams.cloud.microsoft/v2/", &policy, &mut auth)
                .unwrap();
        assert_eq!(teams.host_str(), Some("teams.cloud.microsoft"));

        // Gated federated IdP redirect from login.microsoftonline.com.
        let idp = validate_redirect_hop(
            &ms,
            "https://sso.contoso.example/adfs/ls",
            &policy,
            &mut auth,
        )
        .unwrap();
        assert_eq!(idp.host_str(), Some("sso.contoso.example"));

        // HTTP downgrade is always denied.
        assert!(matches!(
            validate_redirect_hop(&ms, "http://teams.cloud.microsoft/", &policy, &mut auth),
            Err(NetError::RedirectDenied(_))
        ));

        // Arbitrary host from non-login origin is denied.
        assert!(matches!(
            validate_redirect_hop(&teams, "https://evil.example/", &policy, &mut auth),
            Err(NetError::RedirectDenied(_))
        ));
    }

    #[test]
    fn builds_rustls_client_without_error() {
        assert!(RuntimeHttpClient::new(Duration::from_secs(10)).is_ok());
    }
}
