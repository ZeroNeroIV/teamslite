use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use runtime_host::PolicyCookie;
use url::Url;

pub const MSAL_CACHE_KEY_NAME: &str = "msal.cache.encryption";
pub const MSAL_KEY_LIFETIME_SECS: i64 = 90 * 24 * 60 * 60;

/// Per-profile HTTPS-only cookie jar enforcing `HttpOnly`, domain/path scoping,
/// and zeroization on wipe/drop.
#[derive(Default)]
pub struct CookieJar {
    cookies: HashMap<(String, String, String), PolicyCookie>,
}

impl std::fmt::Debug for CookieJar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CookieJar")
            .field("count", &self.cookies.len())
            .finish_non_exhaustive()
    }
}

impl CookieJar {
    fn now_unix() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    fn normalize_domain(raw: &str, origin: Option<&Url>) -> Option<String> {
        let trimmed = raw.trim().trim_start_matches('.').to_ascii_lowercase();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
        origin
            .and_then(|u| u.host_str())
            .map(|h| h.to_ascii_lowercase())
    }

    fn domain_matches(cookie_domain: &str, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        let dom = cookie_domain.trim_start_matches('.').to_ascii_lowercase();
        host == dom || host.ends_with(&format!(".{dom}"))
    }

    fn path_matches(cookie_path: &str, req_path: &str) -> bool {
        let cp = if cookie_path.is_empty() {
            "/"
        } else {
            cookie_path
        };
        req_path.starts_with(cp)
    }

    pub fn set(&mut self, mut cookie: PolicyCookie, origin: Option<&Url>) -> bool {
        if !cookie.secure {
            return false;
        }
        let Some(domain) = Self::normalize_domain(&cookie.domain, origin) else {
            return false;
        };
        cookie.domain = domain.clone();
        if cookie.path.is_empty() {
            cookie.path = "/".to_owned();
        }
        if cookie.name == MSAL_CACHE_KEY_NAME && cookie.expires_unix.is_none() {
            cookie.expires_unix = Some(Self::now_unix() + MSAL_KEY_LIFETIME_SECS);
        }
        let key = (domain, cookie.path.clone(), cookie.name.clone());
        self.cookies.insert(key, cookie);
        true
    }

    pub fn get_for_origin(&mut self, origin: &Url, include_http_only: bool) -> Vec<PolicyCookie> {
        if origin.scheme() != "https" {
            return Vec::new();
        }
        let Some(host) = origin.host_str() else {
            return Vec::new();
        };
        let now = Self::now_unix();
        self.cookies
            .retain(|_, c| c.expires_unix.is_none_or(|exp| exp > now));

        let req_path = origin.path();
        self.cookies
            .values()
            .filter(|c| {
                (include_http_only || !c.http_only)
                    && Self::domain_matches(&c.domain, host)
                    && Self::path_matches(&c.path, req_path)
            })
            .cloned()
            .collect()
    }

    /// Formats non-`HttpOnly` cookies for JS `document.cookie`.
    pub fn document_cookie_string(&mut self, origin: &Url) -> String {
        self.get_for_origin(origin, false)
            .into_iter()
            .map(|c| format!("{}={}", c.name, c.value))
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// Parses a single `name=value` assignment from JS `document.cookie`.
    pub fn set_from_document_cookie(&mut self, origin: &Url, assignment: &str) -> bool {
        let Some((name, rest)) = assignment.split_once('=') else {
            return false;
        };
        let value = rest.split(';').next().unwrap_or("").trim();
        let name = name.trim();
        if name.is_empty() || origin.scheme() != "https" {
            return false;
        }
        let Some(host) = origin.host_str() else {
            return false;
        };
        self.set(
            PolicyCookie {
                name: name.to_owned(),
                value: value.to_owned(),
                domain: host.to_owned(),
                path: "/".to_owned(),
                secure: true,
                http_only: false,
                same_site: runtime_host::SameSitePolicy::Lax,
                expires_unix: None,
            },
            Some(origin),
        )
    }

    pub fn clear(&mut self) {
        self.cookies.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runtime_host::SameSitePolicy;

    #[test]
    fn enforces_http_only_and_domain_scoping() {
        let mut jar = CookieJar::default();
        let ms = Url::parse("https://teams.cloud.microsoft/v2/").unwrap();
        let other = Url::parse("https://login.live.com/").unwrap();

        assert!(jar.set(
            PolicyCookie {
                name: "ESTS".into(),
                value: "http-only-val".into(),
                domain: "teams.cloud.microsoft".into(),
                path: "/".into(),
                secure: true,
                http_only: true,
                same_site: SameSitePolicy::None,
                expires_unix: None,
            },
            Some(&ms),
        ));
        assert!(jar.set(
            PolicyCookie {
                name: MSAL_CACHE_KEY_NAME.into(),
                value: "msal-key".into(),
                domain: "teams.cloud.microsoft".into(),
                path: "/".into(),
                secure: true,
                http_only: false,
                same_site: SameSitePolicy::Lax,
                expires_unix: None,
            },
            Some(&ms),
        ));

        let all = jar.get_for_origin(&ms, true);
        assert_eq!(all.len(), 2);

        let js_str = jar.document_cookie_string(&ms);
        assert!(js_str.contains("msal.cache.encryption=msal-key"));
        assert!(!js_str.contains("http-only-val"));

        assert!(jar.get_for_origin(&other, true).is_empty());
        assert!(!format!("{jar:?}").contains("http-only-val"));
    }
}
