use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use platform::{MemorySecretStore, SecretStore};
use runtime::{CookieJar, HttpFetcher, HttpResponse, NetError, RuntimeWorker};
use runtime_host::{
    AcquireTokenResult, DEFAULT_TEAMS_CLIENT_ID, DeviceAuthPollStatus, DeviceAuthPrompt,
    HostRequest, InteractiveAuthState, NestedAppParams, OriginPolicy, RUNTIME_OAUTH_SERVICE,
    RuntimeAuthStatus, RuntimeError, RuntimeTabHandle, RuntimeTransport, SessionBrowserRuntime,
    WorkerResponse,
};
use serde_json::{Value, json};
use session::Transport as _;
use url::Url;

struct SequencedOAuthFetcher {
    post_responses: Mutex<VecDeque<(String, u16, Value)>>,
}

impl SequencedOAuthFetcher {
    fn new(steps: Vec<(String, u16, Value)>) -> Self {
        Self {
            post_responses: Mutex::new(steps.into_iter().collect()),
        }
    }
}

impl HttpFetcher for SequencedOAuthFetcher {
    fn fetch_get(
        &self,
        url: &Url,
        _cookies: &mut CookieJar,
        _policy: &OriginPolicy,
        _auth: &mut InteractiveAuthState,
    ) -> Result<HttpResponse, NetError> {
        Err(NetError::RedirectDenied(format!("unexpected GET: {url}")))
    }

    fn fetch_post_form(
        &self,
        url: &Url,
        _fields: &[(String, String)],
        _cookies: &mut CookieJar,
        _policy: &OriginPolicy,
        _auth: &mut InteractiveAuthState,
    ) -> Result<HttpResponse, NetError> {
        let mut q = self.post_responses.lock().expect("queue lock");
        let (expected_url, status, body) = q
            .pop_front()
            .ok_or_else(|| NetError::RedirectDenied(format!("no queued response for {url}")))?;
        assert_eq!(url.as_str(), expected_url);
        Ok(HttpResponse {
            final_url: url.clone(),
            status,
            content_type: Some("application/json".into()),
            body: serde_json::to_vec(&body).expect("json serialize"),
        })
    }
}

fn fake_jwt_with_tid(tid: &str) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#);
    let payload = URL_SAFE_NO_PAD.encode(format!(r#"{{"tid":"{tid}"}}"#).as_bytes());
    format!("{header}.{payload}.sig")
}

#[test]
fn device_code_flow_refresh_rotation_redaction_and_wipe() {
    let tid = "11111111-2222-3333-4444-555555555555";
    let jwt = fake_jwt_with_tid(tid);

    let fetcher = SequencedOAuthFetcher::new(vec![
        (
            "https://login.microsoftonline.com/organizations/oauth2/v2.0/devicecode".into(),
            200,
            json!({
                "user_code": "ABCD-1234",
                "device_code": "secret-device-code-xyz",
                "verification_uri": "https://microsoft.com/devicelogin",
                "message": "Enter ABCD-1234",
                "expires_in": 900,
                "interval": 5
            }),
        ),
        (
            "https://login.microsoftonline.com/organizations/oauth2/v2.0/token".into(),
            400,
            json!({ "error": "authorization_pending" }),
        ),
        (
            "https://login.microsoftonline.com/organizations/oauth2/v2.0/token".into(),
            400,
            json!({ "error": "slow_down" }),
        ),
        (
            "https://login.microsoftonline.com/organizations/oauth2/v2.0/token".into(),
            200,
            json!({
                "access_token": jwt,
                "refresh_token": "secret-refresh-token-1",
                "expires_in": 3600,
                "scope": "https://ic3.teams.office.com/Teams.AccessAsUser.All openid profile offline_access"
            }),
        ),
        (
            format!("https://login.microsoftonline.com/{tid}/oauth2/v2.0/token"),
            200,
            json!({
                "access_token": "secret-nested-access-token",
                "refresh_token": "secret-refresh-token-2",
                "expires_in": 3600,
                "scope": "https://graph.microsoft.com/User.ReadBasic.All"
            }),
        ),
    ]);

    let mut worker = RuntimeWorker::with_fetcher(Box::new(fetcher));

    let (resp, _) = worker.handle(HostRequest::StartDeviceAuth {
        profile_id: "work".into(),
        authority: "organizations".into(),
        client_id: DEFAULT_TEAMS_CLIENT_ID.into(),
        scope: "https://ic3.teams.office.com/Teams.AccessAsUser.All openid profile offline_access"
            .into(),
    });
    let WorkerResponse::DeviceAuthStarted(prompt) = resp else {
        panic!("expected DeviceAuthStarted, got {resp:?}");
    };
    assert_eq!(prompt.user_code, "ABCD-1234");
    assert!(!format!("{prompt:?}").contains("secret-device-code-xyz"));

    let (resp, _) = worker.handle(HostRequest::PollDeviceAuth {
        profile_id: "work".into(),
        authority: "organizations".into(),
        client_id: DEFAULT_TEAMS_CLIENT_ID.into(),
        device_code: prompt.device_code.clone(),
    });
    assert!(matches!(
        resp,
        WorkerResponse::DeviceAuthPolled(DeviceAuthPollStatus::Pending)
    ));

    let (resp, _) = worker.handle(HostRequest::PollDeviceAuth {
        profile_id: "work".into(),
        authority: "organizations".into(),
        client_id: DEFAULT_TEAMS_CLIENT_ID.into(),
        device_code: prompt.device_code.clone(),
    });
    assert!(matches!(
        resp,
        WorkerResponse::DeviceAuthPolled(DeviceAuthPollStatus::SlowDown)
    ));

    let (resp, _) = worker.handle(HostRequest::PollDeviceAuth {
        profile_id: "work".into(),
        authority: "organizations".into(),
        client_id: DEFAULT_TEAMS_CLIENT_ID.into(),
        device_code: prompt.device_code.clone(),
    });
    let WorkerResponse::DeviceAuthPolled(poll_status) = resp else {
        panic!("expected DeviceAuthPolled, got {resp:?}");
    };
    assert!(!format!("{poll_status:?}").contains("secret-refresh-token-1"));
    assert!(matches!(
        poll_status,
        DeviceAuthPollStatus::Authorized {
            tenant_id: Some(ref t),
            ..
        } if t == tid
    ));

    // Nested-app forced refresh exercises rotation and tenant routing.
    let (resp, _) = worker.handle(HostRequest::AcquireToken {
        profile_id: "work".into(),
        resource: "https://graph.microsoft.com".into(),
        scope: "User.ReadBasic.All".into(),
        tenant: None,
        margin_ms: 120_000,
        force_refresh: true,
        nested_app: Some(NestedAppParams {
            client_id: "nested-client-id".into(),
            redirect_uri: "brk-nested://localhost".into(),
            broker_redirect_uri: "https://teams.cloud.microsoft".into(),
        }),
    });
    let WorkerResponse::TokenAcquired(tok) = resp else {
        panic!("expected TokenAcquired, got {resp:?}");
    };
    assert_eq!(tok.access_token, "secret-nested-access-token");
    assert_eq!(
        tok.rotated_refresh_token.as_deref(),
        Some("secret-refresh-token-2")
    );
    assert!(!format!("{tok:?}").contains("secret-nested-access-token"));
    assert!(!format!("{tok:?}").contains("secret-refresh-token-2"));

    // Subsequent non-forced call hits the in-memory cache without making an HTTP call.
    let (resp, _) = worker.handle(HostRequest::AcquireToken {
        profile_id: "work".into(),
        resource: "https://graph.microsoft.com".into(),
        scope: "User.ReadBasic.All".into(),
        tenant: None,
        margin_ms: 120_000,
        force_refresh: false,
        nested_app: Some(NestedAppParams {
            client_id: "nested-client-id".into(),
            redirect_uri: "brk-nested://localhost".into(),
            broker_redirect_uri: "https://teams.cloud.microsoft".into(),
        }),
    });
    assert!(
        matches!(resp, WorkerResponse::TokenAcquired(ref t) if t.rotated_refresh_token.is_none())
    );

    // Wiping the profile clears all cached tokens so subsequent acquire requires interaction.
    let (resp, _) = worker.handle(HostRequest::WipeProfile {
        profile_id: "work".into(),
    });
    assert!(matches!(resp, WorkerResponse::Ok));

    let (resp, _) = worker.handle(HostRequest::AcquireToken {
        profile_id: "work".into(),
        resource: "https://graph.microsoft.com".into(),
        scope: "User.ReadBasic.All".into(),
        tenant: None,
        margin_ms: 120_000,
        force_refresh: false,
        nested_app: None,
    });
    assert!(matches!(
        resp,
        WorkerResponse::TokenUnavailable { ref refresh_error }
            if refresh_error.contains("interaction_required")
    ));
}

struct WorkerBridge(Mutex<RuntimeWorker>);

impl WorkerBridge {
    fn new(worker: RuntimeWorker) -> Self {
        Self(Mutex::new(worker))
    }
}

impl SessionBrowserRuntime for WorkerBridge {
    fn ping(&self) -> Result<u32, RuntimeError> {
        Ok(runtime_host::PROTOCOL_VERSION)
    }

    fn open_session(
        &self,
        profile_id: &str,
        origin: &Url,
    ) -> Result<RuntimeTabHandle, RuntimeError> {
        let mut w = self.0.lock().expect("worker lock");
        match w
            .handle(HostRequest::OpenTab {
                profile_id: profile_id.to_owned(),
                origin_url: origin.to_string(),
            })
            .0
        {
            WorkerResponse::TabOpened { tab_id } => Ok(RuntimeTabHandle {
                tab_id,
                profile_id: profile_id.to_owned(),
            }),
            _ => Err(RuntimeError::UnexpectedResponse),
        }
    }

    fn navigate(&self, _tab: &RuntimeTabHandle, _url: &Url) -> Result<String, RuntimeError> {
        Ok("Teams".into())
    }

    fn get_dom_forms(
        &self,
        _tab: &RuntimeTabHandle,
    ) -> Result<(String, Vec<runtime_host::IpcFormInfo>), RuntimeError> {
        Ok(("Teams".into(), Vec::new()))
    }

    fn submit_form(
        &self,
        _tab: &RuntimeTabHandle,
        _form_index: usize,
        _fields: Vec<runtime_host::FormSubmissionField>,
    ) -> Result<String, RuntimeError> {
        Ok("Teams".into())
    }

    fn evaluate_script(
        &self,
        _tab: &RuntimeTabHandle,
        _script: &str,
    ) -> Result<Value, RuntimeError> {
        Ok(Value::Null)
    }

    fn get_cookies(
        &self,
        _tab: &RuntimeTabHandle,
        _origin: &Url,
    ) -> Result<Vec<runtime_host::PolicyCookie>, RuntimeError> {
        Ok(Vec::new())
    }

    fn set_cookies(
        &self,
        _tab: &RuntimeTabHandle,
        _cookies: Vec<runtime_host::PolicyCookie>,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }

    fn set_visible(&self, _tab: &RuntimeTabHandle, _visible: bool) -> Result<(), RuntimeError> {
        Ok(())
    }

    fn hold(&self, _tab: &RuntimeTabHandle, _held: bool) -> Result<(), RuntimeError> {
        Ok(())
    }

    fn wipe_profile(&self, profile_id: &str) -> Result<(), RuntimeError> {
        self.0
            .lock()
            .expect("worker lock")
            .handle(HostRequest::WipeProfile {
                profile_id: profile_id.to_owned(),
            });
        Ok(())
    }

    fn start_device_auth(
        &self,
        profile_id: &str,
        authority: &str,
        client_id: &str,
        scope: &str,
    ) -> Result<DeviceAuthPrompt, RuntimeError> {
        match self
            .0
            .lock()
            .expect("worker lock")
            .handle(HostRequest::StartDeviceAuth {
                profile_id: profile_id.to_owned(),
                authority: authority.to_owned(),
                client_id: client_id.to_owned(),
                scope: scope.to_owned(),
            })
            .0
        {
            WorkerResponse::DeviceAuthStarted(p) => Ok(p),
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
        match self
            .0
            .lock()
            .expect("worker lock")
            .handle(HostRequest::PollDeviceAuth {
                profile_id: profile_id.to_owned(),
                authority: authority.to_owned(),
                client_id: client_id.to_owned(),
                device_code: device_code.to_owned(),
            })
            .0
        {
            WorkerResponse::DeviceAuthPolled(s) => Ok(s),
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
        self.0
            .lock()
            .expect("worker lock")
            .handle(HostRequest::RestoreRefreshToken {
                profile_id: profile_id.to_owned(),
                client_id: client_id.to_owned(),
                tenant_id: tenant_id.map(str::to_owned),
                refresh_token: refresh_token.to_owned(),
            });
        Ok(())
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
        match self
            .0
            .lock()
            .expect("worker lock")
            .handle(HostRequest::AcquireToken {
                profile_id: profile_id.to_owned(),
                resource: resource.to_owned(),
                scope: scope.to_owned(),
                tenant: tenant.map(str::to_owned),
                margin_ms,
                force_refresh,
                nested_app,
            })
            .0
        {
            WorkerResponse::TokenAcquired(r) => Ok(Ok(r)),
            WorkerResponse::TokenUnavailable { refresh_error } => Ok(Err(refresh_error)),
            _ => Err(RuntimeError::UnexpectedResponse),
        }
    }
}

#[tokio::test]
async fn runtime_transport_intercepts_fetch_script_and_persists_rotated_refresh_token() {
    let tid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let fetcher = SequencedOAuthFetcher::new(vec![(
        format!("https://login.microsoftonline.com/{tid}/oauth2/v2.0/token"),
        200,
        json!({
            "access_token": "bearer-from-runtime",
            "refresh_token": "rotated-rt-999",
            "expires_in": 3600,
            "scope": "https://ic3.teams.office.com/Teams.AccessAsUser.All"
        }),
    )]);

    let bridge = Arc::new(WorkerBridge::new(RuntimeWorker::with_fetcher(Box::new(
        fetcher,
    ))));
    let store = Arc::new(MemorySecretStore::default());
    store
        .set(
            RUNTIME_OAUTH_SERVICE,
            "work",
            &json!({
                "client_id": DEFAULT_TEAMS_CLIENT_ID,
                "tenant_id": tid,
                "refresh_token": "initial-rt-111"
            })
            .to_string(),
        )
        .unwrap();

    let statuses = Arc::new(Mutex::new(Vec::new()));
    let statuses_cb = Arc::clone(&statuses);
    let transport = RuntimeTransport::new_with_oauth(
        bridge,
        "work",
        "organizations",
        Some(store.clone()),
        Some(Arc::new(move |s| {
            statuses_cb.lock().expect("statuses lock").push(s);
        })),
    );

    let (control, _events) = transport
        .open(session::App::Teams, false)
        .await
        .unwrap()
        .unwrap();

    let expr = format!(
        "((async ({{requests}}) => {{ return requests; }}))({})",
        json!({
            "requests": [],
            "resource": "https://ic3.teams.office.com",
            "scope": "Teams.AccessAsUser.All",
            "marginMs": 120_000,
            "forceRefresh": false
        })
    );
    let res = control
        .call("Runtime.evaluate", json!({ "expression": expr }))
        .await
        .unwrap();
    assert_eq!(res["result"]["value"], "bearer-from-runtime");

    let saved = store.get(RUNTIME_OAUTH_SERVICE, "work").unwrap();
    assert!(saved.contains("rotated-rt-999"));
    assert_eq!(
        *statuses.lock().expect("statuses lock"),
        vec![RuntimeAuthStatus::SignedIn]
    );
}
