use thiserror::Error;
use url::Url;

use crate::protocol::{
    AcquireTokenResult, DeviceAuthPollStatus, DeviceAuthPrompt, FormSubmissionField, FrameError,
    IpcFormInfo, NestedAppParams, PolicyCookie,
};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RuntimeTabHandle {
    pub tab_id: u64,
    pub profile_id: String,
}

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("origin denied by policy: {0}")]
    OriginDenied(String),
    #[error("invalid profile id: {0}")]
    InvalidProfile(#[from] platform::PathError),
    #[error("sandbox policy rejected: {0}")]
    Sandbox(#[from] platform::SandboxError),
    #[error("IPC frame error: {0}")]
    Frame(#[from] FrameError),
    #[error("worker process I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("worker protocol version mismatch: expected {expected}, got {got}")]
    ProtocolMismatch { expected: u32, got: u32 },
    #[error("worker returned error ({code}): {message}")]
    Worker { code: String, message: String },
    #[error("unexpected worker response")]
    UnexpectedResponse,
}

/// Host-side contract for the specialized out-of-process `teamslite-runtime`
/// micro-engine (T2.1).
pub trait SessionBrowserRuntime: Send + Sync {
    fn ping(&self) -> Result<u32, RuntimeError>;

    fn open_session(
        &self,
        profile_id: &str,
        origin: &Url,
    ) -> Result<RuntimeTabHandle, RuntimeError>;

    fn navigate(&self, tab: &RuntimeTabHandle, url: &Url) -> Result<String, RuntimeError>;

    fn get_dom_forms(
        &self,
        tab: &RuntimeTabHandle,
    ) -> Result<(String, Vec<IpcFormInfo>), RuntimeError>;

    fn submit_form(
        &self,
        tab: &RuntimeTabHandle,
        form_index: usize,
        fields: Vec<FormSubmissionField>,
    ) -> Result<String, RuntimeError>;

    fn evaluate_script(
        &self,
        tab: &RuntimeTabHandle,
        script: &str,
    ) -> Result<serde_json::Value, RuntimeError>;

    fn get_cookies(
        &self,
        tab: &RuntimeTabHandle,
        origin: &Url,
    ) -> Result<Vec<PolicyCookie>, RuntimeError>;

    fn set_cookies(
        &self,
        tab: &RuntimeTabHandle,
        cookies: Vec<PolicyCookie>,
    ) -> Result<(), RuntimeError>;

    fn set_visible(&self, tab: &RuntimeTabHandle, visible: bool) -> Result<(), RuntimeError>;

    fn hold(&self, tab: &RuntimeTabHandle, held: bool) -> Result<(), RuntimeError>;

    fn wipe_profile(&self, profile_id: &str) -> Result<(), RuntimeError>;

    fn start_device_auth(
        &self,
        profile_id: &str,
        authority: &str,
        client_id: &str,
        scope: &str,
    ) -> Result<DeviceAuthPrompt, RuntimeError>;

    fn poll_device_auth(
        &self,
        profile_id: &str,
        authority: &str,
        client_id: &str,
        device_code: &str,
    ) -> Result<DeviceAuthPollStatus, RuntimeError>;

    fn restore_refresh_token(
        &self,
        profile_id: &str,
        client_id: &str,
        tenant_id: Option<&str>,
        refresh_token: &str,
    ) -> Result<(), RuntimeError>;

    #[allow(clippy::too_many_arguments)]
    fn acquire_token(
        &self,
        profile_id: &str,
        resource: &str,
        scope: &str,
        tenant: Option<&str>,
        margin_ms: u64,
        force_refresh: bool,
        nested_app: Option<NestedAppParams>,
    ) -> Result<Result<AcquireTokenResult, String>, RuntimeError>;
}
