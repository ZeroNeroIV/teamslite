use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use runtime_host::{
    AcquireTokenResult, DeviceAuthPollStatus, DeviceAuthPrompt, InteractiveAuthState,
    NestedAppParams, OriginDecision, OriginPolicy,
};
use serde_json::Value;
use url::Url;
use zeroize::Zeroizing;

use crate::cookies::CookieJar;
use crate::net::HttpFetcher;

pub const DEFAULT_TEAMS_CLIENT_ID: &str = "1fec8e78-bce4-4aaf-ab1b-5451cc387264";

struct CachedAccessToken {
    token: Zeroizing<String>,
    expires_at_unix: u64,
    #[allow(dead_code)]
    scopes: Vec<String>,
}

/// Per-profile in-memory OAuth2 token cache inside `teamslite-runtime`.
/// All secret strings are wrapped in `Zeroizing` and cleared on profile wipe.
#[derive(Default)]
pub struct OAuthTokenCache {
    client_id: Option<String>,
    tenant_id: Option<String>,
    refresh_token: Option<Zeroizing<String>>,
    access_tokens: HashMap<String, CachedAccessToken>,
}

impl OAuthTokenCache {
    pub fn restore(&mut self, client_id: String, tenant_id: Option<String>, refresh_token: String) {
        self.client_id = Some(client_id);
        self.tenant_id = tenant_id;
        self.refresh_token = Some(Zeroizing::new(refresh_token));
        self.access_tokens.clear();
    }

    pub fn clear(&mut self) {
        self.client_id = None;
        self.tenant_id = None;
        self.refresh_token = None;
        self.access_tokens.clear();
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn validate_authority_segment(segment: &str) -> Result<(), String> {
    if segment.is_empty()
        || !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("invalid authority segment: {segment:?}"));
    }
    Ok(())
}

/// Extracts the `"tid"` claim from a JWT's payload without verifying signature
/// (used only to identify the home tenant for subsequent `/token` refreshes).
pub fn extract_jwt_tenant_id(jwt: &str) -> Option<String> {
    let payload_b64 = jwt.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    val.get("tid").and_then(|v| v.as_str()).map(str::to_owned)
}

pub fn start_device_auth(
    fetcher: &dyn HttpFetcher,
    policy: &OriginPolicy,
    authority: &str,
    client_id: &str,
    scope: &str,
) -> Result<DeviceAuthPrompt, String> {
    validate_authority_segment(authority)?;
    let url = Url::parse(&format!(
        "https://login.microsoftonline.com/{authority}/oauth2/v2.0/devicecode"
    ))
    .map_err(|e| format!("invalid devicecode url: {e}"))?;
    if policy.check_url(&url, None) == OriginDecision::Denied {
        return Err("devicecode URL denied by origin policy".into());
    }

    let fields = [
        ("client_id".to_owned(), client_id.to_owned()),
        ("scope".to_owned(), scope.to_owned()),
    ];
    let mut cookies = CookieJar::default();
    let mut auth = InteractiveAuthState::default();
    let resp = fetcher
        .fetch_post_form(&url, &fields, &mut cookies, policy, &mut auth)
        .map_err(|e| format!("devicecode request failed: {e}"))?;
    let json: Value = serde_json::from_slice(&resp.body)
        .map_err(|e| format!("invalid devicecode JSON (HTTP {}): {e}", resp.status))?;

    if !(200..300).contains(&resp.status) {
        let err = json
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("devicecode_error");
        let desc = json
            .get("error_description")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .lines()
            .next()
            .unwrap_or("");
        return Err(format!("{err}: {desc}"));
    }

    let user_code = json
        .get("user_code")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "devicecode response missing user_code".to_owned())?
        .to_owned();
    let verification_uri = json
        .get("verification_uri")
        .and_then(|v| v.as_str())
        .unwrap_or("https://microsoft.com/devicelogin")
        .to_owned();
    let message = json
        .get("message")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    let expires_in_secs = json
        .get("expires_in")
        .and_then(|v| v.as_u64())
        .unwrap_or(900);
    let interval_secs = json.get("interval").and_then(|v| v.as_u64()).unwrap_or(5);
    let device_code = json
        .get("device_code")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "devicecode response missing device_code".to_owned())?
        .to_owned();

    Ok(DeviceAuthPrompt {
        user_code,
        verification_uri,
        message,
        expires_in_secs,
        interval_secs,
        device_code,
    })
}

pub fn poll_device_auth(
    fetcher: &dyn HttpFetcher,
    policy: &OriginPolicy,
    cache: &mut OAuthTokenCache,
    authority: &str,
    client_id: &str,
    device_code: &str,
) -> Result<DeviceAuthPollStatus, String> {
    validate_authority_segment(authority)?;
    let url = Url::parse(&format!(
        "https://login.microsoftonline.com/{authority}/oauth2/v2.0/token"
    ))
    .map_err(|e| format!("invalid token url: {e}"))?;
    if policy.check_url(&url, None) == OriginDecision::Denied {
        return Err("token URL denied by origin policy".into());
    }

    let fields = [
        (
            "grant_type".to_owned(),
            "urn:ietf:params:oauth:grant-type:device_code".to_owned(),
        ),
        ("client_id".to_owned(), client_id.to_owned()),
        ("device_code".to_owned(), device_code.to_owned()),
    ];
    let mut cookies = CookieJar::default();
    let mut auth = InteractiveAuthState::default();
    let resp = fetcher
        .fetch_post_form(&url, &fields, &mut cookies, policy, &mut auth)
        .map_err(|e| format!("token poll failed: {e}"))?;
    let json: Value = serde_json::from_slice(&resp.body)
        .map_err(|e| format!("invalid token poll JSON (HTTP {}): {e}", resp.status))?;

    if (200..300).contains(&resp.status)
        && let Some(access_token) = json.get("access_token").and_then(|v| v.as_str())
        && let Some(refresh_token) = json.get("refresh_token").and_then(|v| v.as_str())
    {
        let expires_in_secs = json
            .get("expires_in")
            .and_then(|v| v.as_u64())
            .unwrap_or(3600);
        let tenant_id = json
            .get("id_token")
            .and_then(|v| v.as_str())
            .and_then(extract_jwt_tenant_id)
            .or_else(|| extract_jwt_tenant_id(access_token));
        cache.restore(
            client_id.to_owned(),
            tenant_id.clone(),
            refresh_token.to_owned(),
        );
        return Ok(DeviceAuthPollStatus::Authorized {
            tenant_id,
            client_id: client_id.to_owned(),
            refresh_token: refresh_token.to_owned(),
            expires_in_secs,
        });
    }

    let err_code = json
        .get("error")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown_error");
    match err_code {
        "authorization_pending" => Ok(DeviceAuthPollStatus::Pending),
        "slow_down" => Ok(DeviceAuthPollStatus::SlowDown),
        "expired_token" => Ok(DeviceAuthPollStatus::Expired),
        "access_denied" | "bad_verification_code" => {
            let desc = json
                .get("error_description")
                .and_then(|v| v.as_str())
                .unwrap_or(err_code)
                .lines()
                .next()
                .unwrap_or(err_code)
                .to_owned();
            Ok(DeviceAuthPollStatus::Denied { reason: desc })
        }
        other => {
            let desc = json
                .get("error_description")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .lines()
                .next()
                .unwrap_or("");
            Err(format!("{other}: {desc}"))
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn acquire_token(
    fetcher: &dyn HttpFetcher,
    policy: &OriginPolicy,
    cache: &mut OAuthTokenCache,
    resource: &str,
    scope: &str,
    tenant: Option<&str>,
    margin_ms: u64,
    force_refresh: bool,
    nested_app: Option<&NestedAppParams>,
) -> Result<AcquireTokenResult, String> {
    let base = resource.trim_end_matches('/');
    let cache_key = format!(
        "{base}|{}|{}",
        nested_app.map(|n| n.client_id.as_str()).unwrap_or(""),
        tenant.unwrap_or("")
    );

    let now_secs = now_unix_secs();
    let margin_secs = margin_ms / 1000;
    if !force_refresh
        && let Some(entry) = cache.access_tokens.get(&cache_key)
        && entry.expires_at_unix > now_secs.saturating_add(margin_secs)
    {
        return Ok(AcquireTokenResult {
            access_token: entry.token.as_str().to_owned(),
            expires_in_secs: entry.expires_at_unix.saturating_sub(now_secs),
            rotated_refresh_token: None,
            tenant_id: cache.tenant_id.clone(),
        });
    }

    let refresh_token = cache
        .refresh_token
        .as_ref()
        .ok_or_else(|| "interaction_required: sign-in required".to_owned())?
        .as_str()
        .to_owned();
    let base_client_id = cache
        .client_id
        .clone()
        .unwrap_or_else(|| DEFAULT_TEAMS_CLIENT_ID.to_owned());

    let target_tenant = tenant
        .filter(|s| !s.is_empty())
        .or(cache.tenant_id.as_deref())
        .unwrap_or("organizations");
    validate_authority_segment(target_tenant)?;

    let url = Url::parse(&format!(
        "https://login.microsoftonline.com/{target_tenant}/oauth2/v2.0/token"
    ))
    .map_err(|e| format!("invalid token url: {e}"))?;
    if policy.check_url(&url, None) == OriginDecision::Denied {
        return Err("token URL denied by origin policy".into());
    }

    let _ = scope;
    let requested_scope = format!("{base}/.default openid profile offline_access");

    let mut fields = vec![
        ("grant_type".to_owned(), "refresh_token".to_owned()),
        ("refresh_token".to_owned(), refresh_token),
        ("scope".to_owned(), requested_scope),
    ];
    if let Some(nested) = nested_app {
        fields.push(("client_id".to_owned(), nested.client_id.clone()));
        fields.push(("brk_client_id".to_owned(), base_client_id));
        fields.push(("redirect_uri".to_owned(), nested.redirect_uri.clone()));
        fields.push((
            "brk_redirect_uri".to_owned(),
            nested.broker_redirect_uri.clone(),
        ));
    } else {
        fields.push(("client_id".to_owned(), base_client_id));
    }

    let mut cookies = CookieJar::default();
    let mut auth = InteractiveAuthState::default();
    let resp = fetcher
        .fetch_post_form(&url, &fields, &mut cookies, policy, &mut auth)
        .map_err(|e| format!("refresh request failed: {e}"))?;
    let json: Value = serde_json::from_slice(&resp.body)
        .map_err(|e| format!("invalid refresh JSON (HTTP {}): {e}", resp.status))?;

    if !(200..300).contains(&resp.status) {
        let err = json
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("refresh_error");
        let desc = json
            .get("error_description")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .lines()
            .next()
            .unwrap_or("");
        return Err(if desc.is_empty() {
            err.to_owned()
        } else {
            format!("{err}: {desc}")
        });
    }

    let access_token = json
        .get("access_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "token response missing access_token".to_owned())?
        .to_owned();
    let expires_in_secs = json
        .get("expires_in")
        .and_then(|v| v.as_u64())
        .unwrap_or(3600);
    let scopes: Vec<String> = json
        .get("scope")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let rotated_refresh_token = json
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    if let Some(ref rot) = rotated_refresh_token {
        cache.refresh_token = Some(Zeroizing::new(rot.clone()));
    }
    if cache.tenant_id.is_none() {
        cache.tenant_id = extract_jwt_tenant_id(&access_token);
    }

    cache.access_tokens.insert(
        cache_key,
        CachedAccessToken {
            token: Zeroizing::new(access_token.clone()),
            expires_at_unix: now_unix_secs().saturating_add(expires_in_secs),
            scopes,
        },
    );

    Ok(AcquireTokenResult {
        access_token,
        expires_in_secs,
        rotated_refresh_token,
        tenant_id: cache.tenant_id.clone(),
    })
}
