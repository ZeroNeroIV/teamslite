use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_IPC_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("IPC frame exceeds {MAX_IPC_FRAME_BYTES} byte limit ({0} bytes)")]
    TooLarge(usize),
    #[error("IPC serialization error: {0}")]
    Codec(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SameSitePolicy {
    Strict,
    Lax,
    None,
}

/// Cookie transferred between `runtime-host` and `teamslite-runtime`.
/// Redacts `value` in `Debug` and zeroizes `value` on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyCookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: SameSitePolicy,
    pub expires_unix: Option<i64>,
}

impl std::fmt::Debug for PolicyCookie {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyCookie")
            .field("name", &self.name)
            .field(
                "value",
                if self.value.is_empty() {
                    &"<empty>"
                } else {
                    &"[REDACTED]"
                },
            )
            .field("domain", &self.domain)
            .field("path", &self.path)
            .field("secure", &self.secure)
            .field("http_only", &self.http_only)
            .field("same_site", &self.same_site)
            .field("expires_unix", &self.expires_unix)
            .finish()
    }
}

impl Drop for PolicyCookie {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcFormField {
    pub name: String,
    pub input_type: String,
    pub value: String,
}

impl std::fmt::Debug for IpcFormField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcFormField")
            .field("name", &self.name)
            .field("input_type", &self.input_type)
            .field(
                "value",
                if self.value.is_empty() {
                    &"<empty>"
                } else {
                    &"[REDACTED]"
                },
            )
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcFormInfo {
    pub action: String,
    pub method: String,
    pub fields: Vec<IpcFormField>,
}

/// Form field submitted via `HostRequest::SubmitForm`.
/// Redacts `value` in `Debug` and zeroizes `value` on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormSubmissionField {
    pub name: String,
    pub value: String,
}

impl std::fmt::Debug for FormSubmissionField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FormSubmissionField")
            .field("name", &self.name)
            .field(
                "value",
                if self.value.is_empty() {
                    &"<empty>"
                } else {
                    &"[REDACTED]"
                },
            )
            .finish()
    }
}

impl Drop for FormSubmissionField {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NestedAppParams {
    pub client_id: String,
    pub redirect_uri: String,
    pub broker_redirect_uri: String,
}

/// Device-code prompt returned by Microsoft's `/oauth2/v2.0/devicecode` endpoint.
/// Redacts `device_code` in `Debug` and zeroizes `device_code` on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAuthPrompt {
    pub user_code: String,
    pub verification_uri: String,
    pub message: String,
    pub expires_in_secs: u64,
    pub interval_secs: u64,
    pub device_code: String,
}

impl std::fmt::Debug for DeviceAuthPrompt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceAuthPrompt")
            .field("user_code", &self.user_code)
            .field("verification_uri", &self.verification_uri)
            .field("expires_in_secs", &self.expires_in_secs)
            .field("interval_secs", &self.interval_secs)
            .field(
                "device_code",
                if self.device_code.is_empty() {
                    &"<empty>"
                } else {
                    &"[REDACTED]"
                },
            )
            .finish()
    }
}

impl Drop for DeviceAuthPrompt {
    fn drop(&mut self) {
        self.device_code.zeroize();
    }
}

/// Result of polling `/oauth2/v2.0/token` for a device code.
/// Redacts `refresh_token` in `Debug` and zeroizes it on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DeviceAuthPollStatus {
    Pending,
    SlowDown,
    Authorized {
        tenant_id: Option<String>,
        client_id: String,
        refresh_token: String,
        expires_in_secs: u64,
    },
    Expired,
    Denied {
        reason: String,
    },
}

impl std::fmt::Debug for DeviceAuthPollStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pending => f.write_str("DeviceAuthPollStatus::Pending"),
            Self::SlowDown => f.write_str("DeviceAuthPollStatus::SlowDown"),
            Self::Authorized {
                tenant_id,
                client_id,
                refresh_token,
                expires_in_secs,
            } => f
                .debug_struct("Authorized")
                .field("tenant_id", tenant_id)
                .field("client_id", client_id)
                .field(
                    "refresh_token",
                    if refresh_token.is_empty() {
                        &"<empty>"
                    } else {
                        &"[REDACTED]"
                    },
                )
                .field("expires_in_secs", expires_in_secs)
                .finish(),
            Self::Expired => f.write_str("DeviceAuthPollStatus::Expired"),
            Self::Denied { reason } => f.debug_struct("Denied").field("reason", reason).finish(),
        }
    }
}

impl Drop for DeviceAuthPollStatus {
    fn drop(&mut self) {
        if let Self::Authorized { refresh_token, .. } = self {
            refresh_token.zeroize();
        }
    }
}

/// Acquired OAuth2 access token (and optional rotated refresh token).
/// Redacts secret fields in `Debug` and zeroizes them on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcquireTokenResult {
    pub access_token: String,
    pub expires_in_secs: u64,
    pub rotated_refresh_token: Option<String>,
    pub tenant_id: Option<String>,
}

impl std::fmt::Debug for AcquireTokenResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcquireTokenResult")
            .field(
                "access_token",
                if self.access_token.is_empty() {
                    &"<empty>"
                } else {
                    &"[REDACTED]"
                },
            )
            .field("expires_in_secs", &self.expires_in_secs)
            .field(
                "rotated_refresh_token",
                &self.rotated_refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("tenant_id", &self.tenant_id)
            .finish()
    }
}

impl Drop for AcquireTokenResult {
    fn drop(&mut self) {
        self.access_token.zeroize();
        if let Some(ref mut rot) = self.rotated_refresh_token {
            rot.zeroize();
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostRequest {
    Ping,
    OpenTab {
        profile_id: String,
        origin_url: String,
    },
    Navigate {
        tab_id: u64,
        url: String,
    },
    GetDomForms {
        tab_id: u64,
    },
    SubmitForm {
        tab_id: u64,
        form_index: usize,
        fields: Vec<FormSubmissionField>,
    },
    Evaluate {
        tab_id: u64,
        script: String,
    },
    GetCookies {
        tab_id: u64,
        origin_url: String,
    },
    SetCookies {
        tab_id: u64,
        cookies: Vec<PolicyCookie>,
    },
    SetVisible {
        tab_id: u64,
        visible: bool,
    },
    Hold {
        tab_id: u64,
        held: bool,
    },
    WipeProfile {
        profile_id: String,
    },
    StartDeviceAuth {
        profile_id: String,
        authority: String,
        client_id: String,
        scope: String,
    },
    PollDeviceAuth {
        profile_id: String,
        authority: String,
        client_id: String,
        device_code: String,
    },
    RestoreRefreshToken {
        profile_id: String,
        client_id: String,
        tenant_id: Option<String>,
        refresh_token: String,
    },
    AcquireToken {
        profile_id: String,
        resource: String,
        scope: String,
        tenant: Option<String>,
        margin_ms: u64,
        force_refresh: bool,
        nested_app: Option<NestedAppParams>,
    },
    Shutdown,
}

impl std::fmt::Debug for HostRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ping => f.write_str("HostRequest::Ping"),
            Self::OpenTab {
                profile_id,
                origin_url,
            } => f
                .debug_struct("OpenTab")
                .field("profile_id", profile_id)
                .field("origin_url", origin_url)
                .finish(),
            Self::Navigate { tab_id, url } => f
                .debug_struct("Navigate")
                .field("tab_id", tab_id)
                .field("url", url)
                .finish(),
            Self::GetDomForms { tab_id } => f
                .debug_struct("GetDomForms")
                .field("tab_id", tab_id)
                .finish(),
            Self::SubmitForm {
                tab_id,
                form_index,
                fields,
            } => f
                .debug_struct("SubmitForm")
                .field("tab_id", tab_id)
                .field("form_index", form_index)
                .field("field_count", &fields.len())
                .finish(),
            Self::Evaluate { tab_id, script } => f
                .debug_struct("Evaluate")
                .field("tab_id", tab_id)
                .field("script_len", &script.len())
                .finish(),
            Self::GetCookies { tab_id, origin_url } => f
                .debug_struct("GetCookies")
                .field("tab_id", tab_id)
                .field("origin_url", origin_url)
                .finish(),
            Self::SetCookies { tab_id, cookies } => f
                .debug_struct("SetCookies")
                .field("tab_id", tab_id)
                .field("count", &cookies.len())
                .finish(),
            Self::SetVisible { tab_id, visible } => f
                .debug_struct("SetVisible")
                .field("tab_id", tab_id)
                .field("visible", visible)
                .finish(),
            Self::Hold { tab_id, held } => f
                .debug_struct("Hold")
                .field("tab_id", tab_id)
                .field("held", held)
                .finish(),
            Self::WipeProfile { profile_id } => f
                .debug_struct("WipeProfile")
                .field("profile_id", profile_id)
                .finish(),
            Self::StartDeviceAuth {
                profile_id,
                authority,
                client_id,
                scope,
            } => f
                .debug_struct("StartDeviceAuth")
                .field("profile_id", profile_id)
                .field("authority", authority)
                .field("client_id", client_id)
                .field("scope", scope)
                .finish(),
            Self::PollDeviceAuth {
                profile_id,
                authority,
                client_id,
                device_code,
            } => f
                .debug_struct("PollDeviceAuth")
                .field("profile_id", profile_id)
                .field("authority", authority)
                .field("client_id", client_id)
                .field(
                    "device_code",
                    if device_code.is_empty() {
                        &"<empty>"
                    } else {
                        &"[REDACTED]"
                    },
                )
                .finish(),
            Self::RestoreRefreshToken {
                profile_id,
                client_id,
                tenant_id,
                refresh_token,
            } => f
                .debug_struct("RestoreRefreshToken")
                .field("profile_id", profile_id)
                .field("client_id", client_id)
                .field("tenant_id", tenant_id)
                .field(
                    "refresh_token",
                    if refresh_token.is_empty() {
                        &"<empty>"
                    } else {
                        &"[REDACTED]"
                    },
                )
                .finish(),
            Self::AcquireToken {
                profile_id,
                resource,
                scope,
                tenant,
                margin_ms,
                force_refresh,
                nested_app,
            } => f
                .debug_struct("AcquireToken")
                .field("profile_id", profile_id)
                .field("resource", resource)
                .field("scope", scope)
                .field("tenant", tenant)
                .field("margin_ms", margin_ms)
                .field("force_refresh", force_refresh)
                .field("nested_app", nested_app)
                .finish(),
            Self::Shutdown => f.write_str("HostRequest::Shutdown"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkerResponse {
    Pong {
        protocol_version: u32,
    },
    TabOpened {
        tab_id: u64,
    },
    Navigated {
        url: String,
        title: String,
    },
    DomForms {
        title: String,
        forms: Vec<IpcFormInfo>,
    },
    Evaluated {
        value: serde_json::Value,
    },
    Cookies {
        cookies: Vec<PolicyCookie>,
    },
    DeviceAuthStarted(DeviceAuthPrompt),
    DeviceAuthPolled(DeviceAuthPollStatus),
    TokenAcquired(AcquireTokenResult),
    TokenUnavailable {
        refresh_error: String,
    },
    Ok,
    Error {
        code: String,
        message: String,
    },
}

pub fn encode_frame<T: Serialize>(msg: &T) -> Result<String, FrameError> {
    let mut line = serde_json::to_string(msg)?;
    if line.len() > MAX_IPC_FRAME_BYTES {
        return Err(FrameError::TooLarge(line.len()));
    }
    line.push('\n');
    Ok(line)
}

pub fn decode_frame<T: for<'de> Deserialize<'de>>(line: &str) -> Result<T, FrameError> {
    if line.len() > MAX_IPC_FRAME_BYTES {
        return Err(FrameError::TooLarge(line.len()));
    }
    Ok(serde_json::from_str(line.trim_end())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_and_request_debug_redact_secrets() {
        let cookie = PolicyCookie {
            name: "ESTSAUTHPERSISTENT".into(),
            value: "secret-cookie-payload".into(),
            domain: "login.microsoftonline.com".into(),
            path: "/".into(),
            secure: true,
            http_only: true,
            same_site: SameSitePolicy::None,
            expires_unix: None,
        };
        assert!(!format!("{cookie:?}").contains("secret-cookie-payload"));
        let req = HostRequest::Evaluate {
            tab_id: 1,
            script: "const secret = 'tok123';".into(),
        };
        assert!(!format!("{req:?}").contains("tok123"));
    }

    #[test]
    fn frame_codec_round_trips_and_enforces_size_limit() {
        let frame = encode_frame(&HostRequest::Ping).unwrap();
        let decoded: HostRequest = decode_frame(&frame).unwrap();
        assert_eq!(decoded, HostRequest::Ping);

        let oversized = "a".repeat(MAX_IPC_FRAME_BYTES + 1);
        assert!(matches!(
            decode_frame::<HostRequest>(&oversized),
            Err(FrameError::TooLarge(_))
        ));
    }
}
