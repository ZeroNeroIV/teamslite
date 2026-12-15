use url::Url;

/// Exact and suffix host allowlist matching `docs/runtime-matrix.md`.
const EXACT_HOSTS: &[&str] = &[
    "login.microsoftonline.com",
    "login.live.com",
    "teams.cloud.microsoft",
    "teams.microsoft.com",
    "teams.live.com",
    "graph.microsoft.com",
    "statics.teams.cdn.office.net",
];

const SUFFIX_HOSTS: &[&str] = &[
    ".mcas.ms",
    ".teams.microsoft.com",
    ".teams.office.com",
    ".office.com",
    ".office365.com",
    ".sharepoint.com",
    ".onedrive.com",
    ".skype.com",
];

/// Tracks gated enterprise IdP interactive auth redirects initiated from
/// `login.microsoftonline.com`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InteractiveAuthState {
    pub active_idp_host: Option<String>,
}

impl InteractiveAuthState {
    /// Records an enterprise IdP host when redirected from `login.microsoftonline.com`.
    pub fn begin_federated_redirect(&mut self, from_url: &Url, target_url: &Url) -> bool {
        if from_url.host_str() == Some("login.microsoftonline.com")
            && target_url.scheme() == "https"
            && target_url.username().is_empty()
            && target_url.password().is_none()
            && target_url.port().is_none()
            && let Some(host) = target_url.host_str()
        {
            self.active_idp_host = Some(host.to_ascii_lowercase());
            return true;
        }
        false
    }

    pub fn clear(&mut self) {
        self.active_idp_host = None;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginDecision {
    AllowedMicrosoft,
    AllowedFederatedIdp,
    Denied,
}

/// Strict origin allowlist enforced by both `runtime-host` and `teamslite-runtime`.
#[derive(Debug, Clone, Default)]
pub struct OriginPolicy;

impl OriginPolicy {
    pub fn check_url(&self, url: &Url, auth: Option<&InteractiveAuthState>) -> OriginDecision {
        if !matches!(url.scheme(), "https" | "wss") {
            return OriginDecision::Denied;
        }
        if !url.username().is_empty() || url.password().is_some() || url.port().is_some() {
            return OriginDecision::Denied;
        }
        let Some(host) = url.host_str() else {
            return OriginDecision::Denied;
        };
        let host = host.to_ascii_lowercase();
        if EXACT_HOSTS.contains(&host.as_str())
            || SUFFIX_HOSTS.iter().any(|suffix| {
                host.ends_with(suffix) && host.len() > suffix.len() && !host.starts_with('.')
            })
        {
            return OriginDecision::AllowedMicrosoft;
        }
        if let Some(auth) = auth
            && auth.active_idp_host.as_deref() == Some(host.as_str())
            && url.scheme() == "https"
        {
            return OriginDecision::AllowedFederatedIdp;
        }
        OriginDecision::Denied
    }

    pub fn is_allowed(&self, url_str: &str, auth: Option<&InteractiveAuthState>) -> bool {
        let Ok(url) = Url::parse(url_str) else {
            return false;
        };
        self.check_url(&url, auth) != OriginDecision::Denied
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_documented_microsoft_and_teams_origins() {
        let policy = OriginPolicy;
        for ok in [
            "https://login.microsoftonline.com/",
            "https://login.live.com/oauth20_authorize.srf",
            "https://teams.cloud.microsoft/v2/",
            "https://teams.microsoft.com/",
            "https://teams.live.com/",
            "https://teams.cloud.microsoft.mcas.ms/",
            "https://graph.microsoft.com/v1.0/me",
            "https://ic3.teams.office.com/",
            "https://statics.teams.cdn.office.net/evergreen-assets/x.js",
            "wss://go-eu.trouter.teams.microsoft.com/v4/c",
        ] {
            assert!(policy.is_allowed(ok, None), "expected allow for {ok}");
        }
    }

    #[test]
    fn denies_schemes_ports_userinfo_and_spoofed_suffixes() {
        let policy = OriginPolicy;
        for bad in [
            "http://teams.cloud.microsoft/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,<h1>hi</h1>",
            "https://user:pass@teams.cloud.microsoft/",
            "https://teams.cloud.microsoft:8443/",
            "https://teams.cloud.microsoft.evil.com/",
            "https://evil-mcas.ms/",
            "https://example.com/",
        ] {
            assert!(!policy.is_allowed(bad, None), "expected deny for {bad}");
        }
    }

    #[test]
    fn federated_idp_is_gated_to_interactive_redirect_from_microsoftonline() {
        let policy = OriginPolicy;
        let ms = Url::parse("https://login.microsoftonline.com/saml").unwrap();
        let idp = Url::parse("https://sso.contoso.example/adfs/ls").unwrap();
        let other = Url::parse("https://evil.example/").unwrap();

        assert!(!policy.is_allowed(idp.as_str(), None));

        let mut auth = InteractiveAuthState::default();
        assert!(auth.begin_federated_redirect(&ms, &idp));
        assert_eq!(
            policy.check_url(&idp, Some(&auth)),
            OriginDecision::AllowedFederatedIdp
        );
        assert_eq!(
            policy.check_url(&other, Some(&auth)),
            OriginDecision::Denied
        );

        auth.clear();
        assert_eq!(policy.check_url(&idp, Some(&auth)), OriginDecision::Denied);
    }
}
