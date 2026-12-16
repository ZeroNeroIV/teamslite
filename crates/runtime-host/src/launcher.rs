use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;

use platform::{SandboxPolicy, ensure_private_dir, validate_profile_id};
use url::Url;

use crate::contract::{RuntimeError, RuntimeTabHandle, SessionBrowserRuntime};
use crate::policy::{InteractiveAuthState, OriginDecision, OriginPolicy};
use crate::protocol::{
    AcquireTokenResult, DeviceAuthPollStatus, DeviceAuthPrompt, FormSubmissionField, HostRequest,
    IpcFormInfo, NestedAppParams, PROTOCOL_VERSION, PolicyCookie, WorkerResponse, decode_frame,
    encode_frame,
};

struct WorkerIo {
    _sandbox: runtime_sandbox::SandboxGuard,
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

/// Out-of-process launcher and typed IPC broker for `teamslite-runtime` (T2.2).
pub struct RuntimeHost {
    policy: OriginPolicy,
    auth_state: Mutex<InteractiveAuthState>,
    io: Mutex<WorkerIo>,
}

impl RuntimeHost {
    /// Validates the strict sandbox policy, prepares the private profile
    /// directory, and spawns `worker_bin` with a stripped environment.
    pub fn spawn(worker_bin: &Path, profile_dir: &Path) -> Result<Self, RuntimeError> {
        Self::spawn_with_live_net(worker_bin, profile_dir, false)
    }

    /// Like `spawn`, optionally enabling `TEAMS_RUNTIME_LIVE_NET=1` in the
    /// worker environment so it can reach allowlisted Microsoft endpoints.
    pub fn spawn_with_live_net(
        worker_bin: &Path,
        profile_dir: &Path,
        live_net: bool,
    ) -> Result<Self, RuntimeError> {
        ensure_private_dir(profile_dir)?;
        let abs_profile = if profile_dir.is_absolute() {
            profile_dir.to_path_buf()
        } else {
            std::env::current_dir()?.join(profile_dir)
        };
        let sandbox = SandboxPolicy::strict_runtime(abs_profile);
        sandbox.validate()?;

        let mut cmd = Command::new(worker_bin);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .env_clear();

        // Preserve only minimal OS runtime variables required to load system DLLs/shared libs.
        #[cfg(windows)]
        for var in ["SYSTEMROOT", "WINDIR", "PATH"] {
            if let Ok(val) = std::env::var(var) {
                cmd.env(var, val);
            }
        }
        #[cfg(not(windows))]
        for var in ["PATH", "LD_LIBRARY_PATH", "LC_ALL", "LANG"] {
            if let Ok(val) = std::env::var(var) {
                cmd.env(var, val);
            }
        }
        for var in [
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "NO_PROXY",
            "https_proxy",
            "http_proxy",
            "no_proxy",
        ] {
            if let Ok(val) = std::env::var(var) {
                cmd.env(var, val);
            }
        }
        if live_net {
            cmd.env("TEAMS_RUNTIME_LIVE_NET", "1");
        }

        if let Some(err) = runtime_sandbox::configure_command(&mut cmd, &sandbox).err() {
            return Err(std::io::Error::other(err.to_string()).into());
        }

        let mut child = cmd.spawn()?;
        let sandbox_guard = runtime_sandbox::attach_child(&child, &sandbox)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| std::io::Error::other("missing child stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("missing child stdout"))?;

        let host = Self {
            policy: OriginPolicy,
            auth_state: Mutex::new(InteractiveAuthState::default()),
            io: Mutex::new(WorkerIo {
                _sandbox: sandbox_guard,
                child,
                stdin: BufWriter::new(stdin),
                stdout: BufReader::new(stdout),
            }),
        };
        let version = host.ping()?;
        if version != PROTOCOL_VERSION {
            return Err(RuntimeError::ProtocolMismatch {
                expected: PROTOCOL_VERSION,
                got: version,
            });
        }
        Ok(host)
    }

    /// Resolves the `teamslite-runtime` executable next to the current binary.
    pub fn default_worker_path() -> Result<PathBuf, RuntimeError> {
        let exe = std::env::current_exe()?;
        let dir = exe
            .parent()
            .ok_or_else(|| std::io::Error::other("current_exe has no parent"))?;
        let name = if cfg!(windows) {
            "teamslite-runtime.exe"
        } else {
            "teamslite-runtime"
        };
        Ok(dir.join(name))
    }

    fn exchange(&self, req: &HostRequest) -> Result<WorkerResponse, RuntimeError> {
        let frame = encode_frame(req)?;
        let mut io = self
            .io
            .lock()
            .map_err(|_| std::io::Error::other("worker io mutex poisoned"))?;
        io.stdin.write_all(frame.as_bytes())?;
        io.stdin.flush()?;

        let mut line = String::new();
        let bytes = io.stdout.read_line(&mut line)?;
        if bytes == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "teamslite-runtime exited unexpectedly",
            )
            .into());
        }
        let resp: WorkerResponse = decode_frame(&line)?;
        match resp {
            WorkerResponse::Error { code, message } => Err(RuntimeError::Worker { code, message }),
            other => Ok(other),
        }
    }

    fn ensure_allowed(&self, url: &Url) -> Result<(), RuntimeError> {
        let auth = self
            .auth_state
            .lock()
            .map_err(|_| std::io::Error::other("auth state mutex poisoned"))?;
        if self.policy.check_url(url, Some(&auth)) == OriginDecision::Denied {
            return Err(RuntimeError::OriginDenied(
                url.origin().ascii_serialization(),
            ));
        }
        Ok(())
    }
}

impl Drop for RuntimeHost {
    fn drop(&mut self) {
        if let Ok(mut io) = self.io.lock() {
            if let Ok(frame) = encode_frame(&HostRequest::Shutdown) {
                let _ = io.stdin.write_all(frame.as_bytes());
                let _ = io.stdin.flush();
            }
            let _ = io.child.kill();
            let _ = io.child.wait();
        }
    }
}

impl SessionBrowserRuntime for RuntimeHost {
    fn ping(&self) -> Result<u32, RuntimeError> {
        match self.exchange(&HostRequest::Ping)? {
            WorkerResponse::Pong { protocol_version } => Ok(protocol_version),
            _ => Err(RuntimeError::UnexpectedResponse),
        }
    }

    fn open_session(
        &self,
        profile_id: &str,
        origin: &Url,
    ) -> Result<RuntimeTabHandle, RuntimeError> {
        validate_profile_id(profile_id)?;
        self.ensure_allowed(origin)?;
        match self.exchange(&HostRequest::OpenTab {
            profile_id: profile_id.to_owned(),
            origin_url: origin.to_string(),
        })? {
            WorkerResponse::TabOpened { tab_id } => Ok(RuntimeTabHandle {
                tab_id,
                profile_id: profile_id.to_owned(),
            }),
            _ => Err(RuntimeError::UnexpectedResponse),
        }
    }

    fn navigate(&self, tab: &RuntimeTabHandle, url: &Url) -> Result<String, RuntimeError> {
        self.ensure_allowed(url)?;
        match self.exchange(&HostRequest::Navigate {
            tab_id: tab.tab_id,
            url: url.to_string(),
        })? {
            WorkerResponse::Navigated { title, .. } => Ok(title),
            _ => Err(RuntimeError::UnexpectedResponse),
        }
    }

    fn get_dom_forms(
        &self,
        tab: &RuntimeTabHandle,
    ) -> Result<(String, Vec<IpcFormInfo>), RuntimeError> {
        match self.exchange(&HostRequest::GetDomForms { tab_id: tab.tab_id })? {
            WorkerResponse::DomForms { title, forms } => Ok((title, forms)),
            _ => Err(RuntimeError::UnexpectedResponse),
        }
    }

    fn submit_form(
        &self,
        tab: &RuntimeTabHandle,
        form_index: usize,
        fields: Vec<FormSubmissionField>,
    ) -> Result<String, RuntimeError> {
        match self.exchange(&HostRequest::SubmitForm {
            tab_id: tab.tab_id,
            form_index,
            fields,
        })? {
            WorkerResponse::Navigated { title, .. } => Ok(title),
            _ => Err(RuntimeError::UnexpectedResponse),
        }
    }

    fn evaluate_script(
        &self,
        tab: &RuntimeTabHandle,
        script: &str,
    ) -> Result<serde_json::Value, RuntimeError> {
        match self.exchange(&HostRequest::Evaluate {
            tab_id: tab.tab_id,
            script: script.to_owned(),
        })? {
            WorkerResponse::Evaluated { value } => Ok(value),
            _ => Err(RuntimeError::UnexpectedResponse),
        }
    }

    fn get_cookies(
        &self,
        tab: &RuntimeTabHandle,
        origin: &Url,
    ) -> Result<Vec<PolicyCookie>, RuntimeError> {
        self.ensure_allowed(origin)?;
        match self.exchange(&HostRequest::GetCookies {
            tab_id: tab.tab_id,
            origin_url: origin.to_string(),
        })? {
            WorkerResponse::Cookies { cookies } => Ok(cookies),
            _ => Err(RuntimeError::UnexpectedResponse),
        }
    }

    fn set_cookies(
        &self,
        tab: &RuntimeTabHandle,
        cookies: Vec<PolicyCookie>,
    ) -> Result<(), RuntimeError> {
        match self.exchange(&HostRequest::SetCookies {
            tab_id: tab.tab_id,
            cookies,
        })? {
            WorkerResponse::Ok => Ok(()),
            _ => Err(RuntimeError::UnexpectedResponse),
        }
    }

    fn set_visible(&self, tab: &RuntimeTabHandle, visible: bool) -> Result<(), RuntimeError> {
        match self.exchange(&HostRequest::SetVisible {
            tab_id: tab.tab_id,
            visible,
        })? {
            WorkerResponse::Ok => Ok(()),
            _ => Err(RuntimeError::UnexpectedResponse),
        }
    }

    fn hold(&self, tab: &RuntimeTabHandle, held: bool) -> Result<(), RuntimeError> {
        match self.exchange(&HostRequest::Hold {
            tab_id: tab.tab_id,
            held,
        })? {
            WorkerResponse::Ok => Ok(()),
            _ => Err(RuntimeError::UnexpectedResponse),
        }
    }

    fn wipe_profile(&self, profile_id: &str) -> Result<(), RuntimeError> {
        validate_profile_id(profile_id)?;
        match self.exchange(&HostRequest::WipeProfile {
            profile_id: profile_id.to_owned(),
        })? {
            WorkerResponse::Ok => Ok(()),
            _ => Err(RuntimeError::UnexpectedResponse),
        }
    }

    fn start_device_auth(
        &self,
        profile_id: &str,
        authority: &str,
        client_id: &str,
        scope: &str,
    ) -> Result<DeviceAuthPrompt, RuntimeError> {
        validate_profile_id(profile_id)?;
        match self.exchange(&HostRequest::StartDeviceAuth {
            profile_id: profile_id.to_owned(),
            authority: authority.to_owned(),
            client_id: client_id.to_owned(),
            scope: scope.to_owned(),
        })? {
            WorkerResponse::DeviceAuthStarted(prompt) => Ok(prompt),
            _ => Err(RuntimeError::UnexpectedResponse),
        }
    }

    fn poll_device_auth(
        &self,
        profile_id: &str,
        authority: &str,
        client_id: &str,
        device_code: &str,
    ) -> Result<DeviceAuthPollStatus, RuntimeError> {
        validate_profile_id(profile_id)?;
        match self.exchange(&HostRequest::PollDeviceAuth {
            profile_id: profile_id.to_owned(),
            authority: authority.to_owned(),
            client_id: client_id.to_owned(),
            device_code: device_code.to_owned(),
        })? {
            WorkerResponse::DeviceAuthPolled(status) => Ok(status),
            _ => Err(RuntimeError::UnexpectedResponse),
        }
    }

    fn restore_refresh_token(
        &self,
        profile_id: &str,
        client_id: &str,
        tenant_id: Option<&str>,
        refresh_token: &str,
    ) -> Result<(), RuntimeError> {
        validate_profile_id(profile_id)?;
        match self.exchange(&HostRequest::RestoreRefreshToken {
            profile_id: profile_id.to_owned(),
            client_id: client_id.to_owned(),
            tenant_id: tenant_id.map(str::to_owned),
            refresh_token: refresh_token.to_owned(),
        })? {
            WorkerResponse::Ok => Ok(()),
            _ => Err(RuntimeError::UnexpectedResponse),
        }
    }

    fn acquire_token(
        &self,
        profile_id: &str,
        resource: &str,
        scope: &str,
        tenant: Option<&str>,
        margin_ms: u64,
        force_refresh: bool,
        nested_app: Option<NestedAppParams>,
    ) -> Result<Result<AcquireTokenResult, String>, RuntimeError> {
        validate_profile_id(profile_id)?;
        match self.exchange(&HostRequest::AcquireToken {
            profile_id: profile_id.to_owned(),
            resource: resource.to_owned(),
            scope: scope.to_owned(),
            tenant: tenant.map(str::to_owned),
            margin_ms,
            force_refresh,
            nested_app,
        })? {
            WorkerResponse::TokenAcquired(res) => Ok(Ok(res)),
            WorkerResponse::TokenUnavailable { refresh_error } => Ok(Err(refresh_error)),
            _ => Err(RuntimeError::UnexpectedResponse),
        }
    }
}
