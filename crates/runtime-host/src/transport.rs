use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use platform::SecretStore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use session::{App, BoxFuture, Diagnosis, Error as SessionError, OpenedTab, TabChannel, Transport};
use url::Url;
use zeroize::Zeroize;

use crate::contract::{RuntimeError, RuntimeTabHandle, SessionBrowserRuntime};
use crate::protocol::{DeviceAuthPollStatus, NestedAppParams, PolicyCookie, SameSitePolicy};

pub const RUNTIME_OAUTH_SERVICE: &str = "teamslite.runtime-oauth";
pub const DEFAULT_TEAMS_CLIENT_ID: &str = "1fec8e78-bce4-4aaf-ab1b-5451cc387264";
pub const DEFAULT_TEAMS_DEVICE_SCOPE: &str =
    "https://ic3.teams.office.com/Teams.AccessAsUser.All openid profile offline_access";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeAuthStatus {
    AwaitingDeviceCode {
        user_code: String,
        verification_uri: String,
        message: String,
    },
    SignedIn,
    Failed(String),
}

pub type AuthStatusCallback = Arc<dyn Fn(RuntimeAuthStatus) + Send + Sync>;

#[derive(Serialize, Deserialize)]
struct StoredOAuthRecord {
    client_id: String,
    tenant_id: Option<String>,
    refresh_token: String,
}

impl Drop for StoredOAuthRecord {
    fn drop(&mut self) {
        self.refresh_token.zeroize();
    }
}

struct AuthCoordinator {
    runtime: Arc<dyn SessionBrowserRuntime>,
    profile_id: String,
    authority: String,
    secret_store: Option<Arc<dyn SecretStore>>,
    on_auth: Option<AuthStatusCallback>,
    auth_in_flight: Mutex<bool>,
    login_pending: AtomicBool,
    cached_client_id: Mutex<String>,
    cached_tenant_id: Mutex<Option<String>>,
}

impl AuthCoordinator {
    fn emit(&self, status: RuntimeAuthStatus) {
        if let Some(cb) = &self.on_auth {
            cb(status);
        }
    }

    fn persist_refresh_token(&self, client_id: &str, tenant_id: Option<&str>, refresh_token: &str) {
        if let Some(store) = &self.secret_store {
            let record = StoredOAuthRecord {
                client_id: client_id.to_owned(),
                tenant_id: tenant_id.map(str::to_owned),
                refresh_token: refresh_token.to_owned(),
            };
            if let Ok(json) = serde_json::to_string(&record) {
                let mut z = zeroize::Zeroizing::new(json);
                let _ = store.set(RUNTIME_OAUTH_SERVICE, &self.profile_id, &z);
                z.zeroize();
            }
        }
    }

    fn restore_from_store(&self) {
        let Some(store) = &self.secret_store else {
            return;
        };
        let Ok(raw) = store.get(RUNTIME_OAUTH_SERVICE, &self.profile_id) else {
            return;
        };
        if let Ok(record) = serde_json::from_str::<StoredOAuthRecord>(raw.as_str()) {
            *self.cached_client_id.lock().expect("client_id lock") = record.client_id.clone();
            *self.cached_tenant_id.lock().expect("tenant_id lock") = record.tenant_id.clone();
            let _ = self.runtime.restore_refresh_token(
                &self.profile_id,
                &record.client_id,
                record.tenant_id.as_deref(),
                &record.refresh_token,
            );
        }
    }

    fn ensure_device_auth_started(self: &Arc<Self>) {
        {
            let mut in_flight = self.auth_in_flight.lock().expect("auth_in_flight lock");
            if *in_flight {
                return;
            }
            *in_flight = true;
        }
        self.login_pending.store(true, Ordering::SeqCst);

        let coord = Arc::clone(self);
        std::thread::Builder::new()
            .name("teamslite-device-auth".into())
            .spawn(move || {
                coord.run_device_auth_loop();
                coord.login_pending.store(false, Ordering::SeqCst);
                *coord.auth_in_flight.lock().expect("auth_in_flight lock") = false;
            })
            .ok();
    }

    fn run_device_auth_loop(&self) {
        let client_id = self
            .cached_client_id
            .lock()
            .expect("client_id lock")
            .clone();
        let prompt = match self.runtime.start_device_auth(
            &self.profile_id,
            &self.authority,
            &client_id,
            DEFAULT_TEAMS_DEVICE_SCOPE,
        ) {
            Ok(p) => p,
            Err(e) => {
                self.emit(RuntimeAuthStatus::Failed(e.to_string()));
                return;
            }
        };

        self.emit(RuntimeAuthStatus::AwaitingDeviceCode {
            user_code: prompt.user_code.clone(),
            verification_uri: prompt.verification_uri.clone(),
            message: prompt.message.clone(),
        });

        let mut interval = Duration::from_secs(prompt.interval_secs.max(2));
        let deadline =
            std::time::Instant::now() + Duration::from_secs(prompt.expires_in_secs.max(60));

        while std::time::Instant::now() < deadline {
            std::thread::sleep(interval);
            match self.runtime.poll_device_auth(
                &self.profile_id,
                &self.authority,
                &client_id,
                &prompt.device_code,
            ) {
                Ok(DeviceAuthPollStatus::Pending) => {}
                Ok(DeviceAuthPollStatus::SlowDown) => {
                    interval += Duration::from_secs(5);
                }
                Ok(DeviceAuthPollStatus::Authorized {
                    ref tenant_id,
                    client_id: ref authed_client_id,
                    ref refresh_token,
                    ..
                }) => {
                    *self.cached_client_id.lock().expect("client_id lock") =
                        authed_client_id.clone();
                    *self.cached_tenant_id.lock().expect("tenant_id lock") = tenant_id.clone();
                    self.persist_refresh_token(
                        authed_client_id,
                        tenant_id.as_deref(),
                        refresh_token,
                    );
                    self.emit(RuntimeAuthStatus::SignedIn);
                    return;
                }
                Ok(DeviceAuthPollStatus::Expired) => {
                    self.emit(RuntimeAuthStatus::Failed("device code expired".into()));
                    return;
                }
                Ok(DeviceAuthPollStatus::Denied { ref reason }) => {
                    self.emit(RuntimeAuthStatus::Failed(reason.clone()));
                    return;
                }
                Err(e) => {
                    self.emit(RuntimeAuthStatus::Failed(e.to_string()));
                    return;
                }
            }
        }
        self.emit(RuntimeAuthStatus::Failed("device code timed out".into()));
    }
}

/// Parses the JSON payload from `session::Session`'s `({script})({payload})` invocation.
pub fn parse_fetch_script_payload(expression: &str) -> Option<Value> {
    let trimmed = expression.trim();
    let inner = trimmed.strip_prefix('(')?.strip_suffix(')')?;
    let json_str = if let Some(idx) = inner.rfind("}))(") {
        &inner[idx + 4..]
    } else {
        let idx = inner.rfind("})(")?;
        &inner[idx + 3..]
    };
    let val: Value = serde_json::from_str(json_str).ok()?;
    if val.get("requests").and_then(|v| v.as_array()).is_some()
        && val.get("resource").and_then(|v| v.as_str()).is_some()
        && val.get("scope").and_then(|v| v.as_str()).is_some()
    {
        Some(val)
    } else {
        None
    }
}

/// Adapts a `SessionBrowserRuntime` to `session::Transport` so `session::Session`
/// can run against `teamslite-runtime` without touching core protocol logic.
pub struct RuntimeTransport {
    runtime: Arc<dyn SessionBrowserRuntime>,
    auth: Arc<AuthCoordinator>,
    profile_id: String,
    tabs: Mutex<HashMap<App, RuntimeTabHandle>>,
}

impl RuntimeTransport {
    pub fn new(runtime: Arc<dyn SessionBrowserRuntime>, profile_id: impl Into<String>) -> Self {
        Self::new_with_oauth(runtime, profile_id, "organizations", None, None)
    }

    pub fn new_with_oauth(
        runtime: Arc<dyn SessionBrowserRuntime>,
        profile_id: impl Into<String>,
        authority: impl Into<String>,
        secret_store: Option<Arc<dyn SecretStore>>,
        on_auth: Option<AuthStatusCallback>,
    ) -> Self {
        let profile_id = profile_id.into();
        let auth = Arc::new(AuthCoordinator {
            runtime: Arc::clone(&runtime),
            profile_id: profile_id.clone(),
            authority: authority.into(),
            secret_store,
            on_auth,
            auth_in_flight: Mutex::new(false),
            login_pending: AtomicBool::new(false),
            cached_client_id: Mutex::new(DEFAULT_TEAMS_CLIENT_ID.to_owned()),
            cached_tenant_id: Mutex::new(None),
        });
        auth.restore_from_store();
        Self {
            runtime,
            auth,
            profile_id,
            tabs: Mutex::new(HashMap::new()),
        }
    }

    fn origin_for_app(app: App) -> Url {
        let raw = match app {
            App::Teams => "https://teams.cloud.microsoft/",
            App::Personal => "https://teams.live.com/",
        };
        Url::parse(raw).expect("static app origin is valid")
    }

    fn ensure_tab(&self, app: App) -> Result<RuntimeTabHandle, RuntimeError> {
        let mut guard = self.tabs.lock().expect("tabs lock");
        if let Some(existing) = guard.get(&app) {
            return Ok(existing.clone());
        }
        let origin = Self::origin_for_app(app);
        let handle = self.runtime.open_session(&self.profile_id, &origin)?;
        guard.insert(app, handle.clone());
        Ok(handle)
    }

    fn dispatch_tab_command(
        runtime: &dyn SessionBrowserRuntime,
        auth: &Arc<AuthCoordinator>,
        tab: &RuntimeTabHandle,
        app: App,
        method: &str,
        params: &Value,
    ) -> std::result::Result<Value, SessionError> {
        match method {
            "Runtime.evaluate" => {
                let expr = params
                    .get("expression")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        SessionError::Cdp("Runtime.evaluate missing expression".into())
                    })?;
                if let Some(payload) = parse_fetch_script_payload(expr)
                    && payload
                        .get("requests")
                        .and_then(|v| v.as_array())
                        .is_some_and(|a| a.is_empty())
                {
                    let resource = payload
                        .get("resource")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    let scope = payload
                        .get("scope")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    let tenant = payload.get("tenant").and_then(|v| v.as_str());
                    let margin_ms = payload
                        .get("marginMs")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(120_000);
                    let force_refresh = payload
                        .get("forceRefresh")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let nested_app = payload.get("nestedApp").and_then(|v| {
                        let client_id = v.get("clientId")?.as_str()?.to_owned();
                        let redirect_uri = v.get("redirectUri")?.as_str()?.to_owned();
                        let broker_redirect_uri = v.get("brokerRedirectUri")?.as_str()?.to_owned();
                        Some(NestedAppParams {
                            client_id,
                            redirect_uri,
                            broker_redirect_uri,
                        })
                    });

                    match runtime
                        .acquire_token(
                            &tab.profile_id,
                            resource,
                            scope,
                            tenant,
                            margin_ms,
                            force_refresh,
                            nested_app,
                        )
                        .map_err(|e| SessionError::Cdp(e.to_string()))?
                    {
                        Ok(token_res) => {
                            if let Some(ref tid) = token_res.tenant_id {
                                *auth.cached_tenant_id.lock().expect("tenant_id lock") =
                                    Some(tid.clone());
                            }
                            if let Some(ref rot) = token_res.rotated_refresh_token {
                                let cid = auth
                                    .cached_client_id
                                    .lock()
                                    .expect("client_id lock")
                                    .clone();
                                let tid = auth
                                    .cached_tenant_id
                                    .lock()
                                    .expect("tenant_id lock")
                                    .clone();
                                auth.persist_refresh_token(&cid, tid.as_deref(), rot);
                            }
                            auth.emit(RuntimeAuthStatus::SignedIn);
                            return Ok(json!({ "result": { "value": token_res.access_token } }));
                        }
                        Err(refresh_error) => {
                            if refresh_error.contains("interaction_required")
                                || refresh_error.contains("invalid_grant")
                            {
                                auth.ensure_device_auth_started();
                            }
                            return Ok(json!({
                                "result": {
                                    "value": {
                                        "noToken": true,
                                        "refreshError": refresh_error,
                                        "page": {
                                            "visibility": "visible",
                                            "plain": 0,
                                            "sealed": 0,
                                            "opened": 0
                                        }
                                    }
                                }
                            }));
                        }
                    }
                }

                let val = runtime
                    .evaluate_script(tab, expr)
                    .map_err(|e| SessionError::Cdp(e.to_string()))?;
                Ok(json!({ "result": { "value": val } }))
            }
            "Page.navigate" => {
                let url_str = params
                    .get("url")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| SessionError::Cdp("Page.navigate missing url".into()))?;
                let url = Url::parse(url_str)
                    .map_err(|e| SessionError::Cdp(format!("invalid url: {e}")))?;
                runtime
                    .navigate(tab, &url)
                    .map_err(|e| SessionError::Cdp(e.to_string()))?;
                Ok(json!({}))
            }
            "Page.reload" => {
                let url = Self::origin_for_app(app);
                runtime
                    .navigate(tab, &url)
                    .map_err(|e| SessionError::Cdp(e.to_string()))?;
                Ok(json!({}))
            }
            "Storage.getCookies" => {
                let origin = Self::origin_for_app(app);
                let cookies = runtime
                    .get_cookies(tab, &origin)
                    .map_err(|e| SessionError::Cdp(e.to_string()))?;
                let list: Vec<Value> = cookies
                    .into_iter()
                    .map(|c| {
                        json!({
                            "name": c.name,
                            "value": c.value,
                            "domain": c.domain,
                            "path": c.path,
                            "secure": c.secure,
                            "httpOnly": c.http_only,
                            "expires": c.expires_unix.unwrap_or(-1),
                        })
                    })
                    .collect();
                Ok(json!({ "cookies": list }))
            }
            "Storage.setCookies" => {
                let raw_list = params
                    .get("cookies")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| {
                        SessionError::Cdp("Storage.setCookies missing cookies array".into())
                    })?;
                let mut parsed = Vec::with_capacity(raw_list.len());
                for item in raw_list {
                    let name = item
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned();
                    let value = item
                        .get("value")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned();
                    let domain = item
                        .get("domain")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned();
                    let path = item
                        .get("path")
                        .and_then(|v| v.as_str())
                        .unwrap_or("/")
                        .to_owned();
                    parsed.push(PolicyCookie {
                        name,
                        value,
                        domain,
                        path,
                        secure: item.get("secure").and_then(|v| v.as_bool()).unwrap_or(true),
                        http_only: item
                            .get("httpOnly")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                        same_site: SameSitePolicy::Lax,
                        expires_unix: item.get("expires").and_then(|v| v.as_i64()),
                    });
                }
                runtime
                    .set_cookies(tab, parsed)
                    .map_err(|e| SessionError::Cdp(e.to_string()))?;
                Ok(json!({}))
            }
            _ => Ok(json!({})),
        }
    }
}

impl Transport for RuntimeTransport {
    fn check(&self) -> BoxFuture<'_, session::Result<()>> {
        Box::pin(async move {
            let rt = Arc::clone(&self.runtime);
            tokio::task::spawn_blocking(move || rt.ping())
                .await
                .map_err(|e| SessionError::Cdp(e.to_string()))?
                .map(|_| ())
                .map_err(|e| SessionError::Cdp(e.to_string()))
        })
    }

    fn open(
        &self,
        app: App,
        with_events: bool,
    ) -> BoxFuture<'_, session::Result<Option<OpenedTab>>> {
        Box::pin(async move {
            let tab = self
                .ensure_tab(app)
                .map_err(|e| SessionError::Cdp(e.to_string()))?;
            let channel = TabChannel::new(with_events);
            let mut commands = channel.commands;
            let _event_sink = channel.event_sink;
            let rt = Arc::clone(&self.runtime);
            let auth = Arc::clone(&self.auth);

            tokio::spawn(async move {
                while let Some(cmd) = commands.recv().await {
                    let rt_inner = Arc::clone(&rt);
                    let auth_inner = Arc::clone(&auth);
                    let tab_inner = tab.clone();
                    let method = cmd.method.clone();
                    let params = cmd.params.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        Self::dispatch_tab_command(
                            rt_inner.as_ref(),
                            &auth_inner,
                            &tab_inner,
                            app,
                            &method,
                            &params,
                        )
                    })
                    .await
                    .unwrap_or_else(|e| Err(SessionError::Cdp(e.to_string())));
                    cmd.respond(res);
                }
            });

            Ok(Some((channel.control, channel.events)))
        })
    }

    fn wake(&self, app: App) -> BoxFuture<'_, session::Result<()>> {
        Box::pin(async move {
            let tab = self
                .ensure_tab(app)
                .map_err(|e| SessionError::Cdp(e.to_string()))?;
            let rt = Arc::clone(&self.runtime);
            let url = Self::origin_for_app(app);
            tokio::task::spawn_blocking(move || rt.navigate(&tab, &url))
                .await
                .map_err(|e| SessionError::Cdp(e.to_string()))?
                .map(|_| ())
                .map_err(|e| SessionError::Cdp(e.to_string()))
        })
    }

    fn diagnose(&self) -> BoxFuture<'_, session::Result<Diagnosis>> {
        Box::pin(async move {
            let app_tab_open = !self.tabs.lock().expect("tabs lock").is_empty();
            let login_pending = self.auth.login_pending.load(Ordering::SeqCst);
            Ok(Diagnosis {
                login_pending,
                app_tab_open,
            })
        })
    }

    fn supports_cdp(&self) -> bool {
        false
    }

    fn supports_cookie_storage(&self) -> bool {
        true
    }

    fn hold(&self, app: App, held: bool) {
        if let Some(tab) = self.tabs.lock().expect("tabs lock").get(&app).cloned() {
            let _ = self.runtime.hold(&tab, held);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockRuntime;

    impl SessionBrowserRuntime for MockRuntime {
        fn ping(&self) -> Result<u32, RuntimeError> {
            Ok(crate::PROTOCOL_VERSION)
        }

        fn open_session(
            &self,
            profile_id: &str,
            _origin: &Url,
        ) -> Result<RuntimeTabHandle, RuntimeError> {
            Ok(RuntimeTabHandle {
                tab_id: 7,
                profile_id: profile_id.to_owned(),
            })
        }

        fn navigate(&self, _tab: &RuntimeTabHandle, _url: &Url) -> Result<String, RuntimeError> {
            Ok("Teams".into())
        }

        fn get_dom_forms(
            &self,
            _tab: &RuntimeTabHandle,
        ) -> Result<(String, Vec<crate::IpcFormInfo>), RuntimeError> {
            Ok(("Teams".into(), Vec::new()))
        }

        fn submit_form(
            &self,
            _tab: &RuntimeTabHandle,
            _form_index: usize,
            _fields: Vec<crate::FormSubmissionField>,
        ) -> Result<String, RuntimeError> {
            Ok("Teams".into())
        }

        fn evaluate_script(
            &self,
            _tab: &RuntimeTabHandle,
            script: &str,
        ) -> Result<Value, RuntimeError> {
            Ok(json!({ "echo": script }))
        }

        fn get_cookies(
            &self,
            _tab: &RuntimeTabHandle,
            _origin: &Url,
        ) -> Result<Vec<PolicyCookie>, RuntimeError> {
            Ok(vec![])
        }

        fn set_cookies(
            &self,
            _tab: &RuntimeTabHandle,
            _cookies: Vec<PolicyCookie>,
        ) -> Result<(), RuntimeError> {
            Ok(())
        }

        fn set_visible(&self, _tab: &RuntimeTabHandle, _visible: bool) -> Result<(), RuntimeError> {
            Ok(())
        }

        fn hold(&self, _tab: &RuntimeTabHandle, _held: bool) -> Result<(), RuntimeError> {
            Ok(())
        }

        fn wipe_profile(&self, _profile_id: &str) -> Result<(), RuntimeError> {
            Ok(())
        }

        fn start_device_auth(
            &self,
            _profile_id: &str,
            _authority: &str,
            _client_id: &str,
            _scope: &str,
        ) -> Result<crate::DeviceAuthPrompt, RuntimeError> {
            Err(RuntimeError::UnexpectedResponse)
        }

        fn poll_device_auth(
            &self,
            _profile_id: &str,
            _authority: &str,
            _client_id: &str,
            _device_code: &str,
        ) -> Result<DeviceAuthPollStatus, RuntimeError> {
            Err(RuntimeError::UnexpectedResponse)
        }

        fn restore_refresh_token(
            &self,
            _profile_id: &str,
            _client_id: &str,
            _tenant_id: Option<&str>,
            _refresh_token: &str,
        ) -> Result<(), RuntimeError> {
            Ok(())
        }

        fn acquire_token(
            &self,
            _profile_id: &str,
            _resource: &str,
            _scope: &str,
            _tenant: Option<&str>,
            _margin_ms: u64,
            _force_refresh: bool,
            _nested_app: Option<NestedAppParams>,
        ) -> Result<Result<crate::AcquireTokenResult, String>, RuntimeError> {
            Ok(Err("interaction_required: mock".into()))
        }
    }

    #[tokio::test]
    async fn runtime_transport_bridges_session_commands() {
        let transport = RuntimeTransport::new(Arc::new(MockRuntime), "work");
        assert!(!transport.supports_cdp());
        assert!(transport.supports_cookie_storage());
        transport.check().await.unwrap();

        let (control, _events) = transport.open(App::Teams, false).await.unwrap().unwrap();
        let res = control
            .call("Runtime.evaluate", json!({ "expression": "1+1" }))
            .await
            .unwrap();
        assert_eq!(res["result"]["value"]["echo"], "1+1");
        assert!(transport.diagnose().await.unwrap().app_tab_open);
    }
}
