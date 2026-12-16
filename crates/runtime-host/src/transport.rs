use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use session::{App, BoxFuture, Diagnosis, Error as SessionError, OpenedTab, TabChannel, Transport};
use url::Url;

use crate::contract::{RuntimeError, RuntimeTabHandle, SessionBrowserRuntime};
use crate::protocol::{PolicyCookie, SameSitePolicy};

/// Adapts a `SessionBrowserRuntime` to `session::Transport` so `session::Session`
/// can run against `teamslite-runtime` without touching core protocol logic.
pub struct RuntimeTransport {
    runtime: Arc<dyn SessionBrowserRuntime>,
    profile_id: String,
    tabs: Mutex<HashMap<App, RuntimeTabHandle>>,
}

impl RuntimeTransport {
    pub fn new(runtime: Arc<dyn SessionBrowserRuntime>, profile_id: impl Into<String>) -> Self {
        Self {
            runtime,
            profile_id: profile_id.into(),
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

            tokio::spawn(async move {
                while let Some(cmd) = commands.recv().await {
                    let rt_inner = Arc::clone(&rt);
                    let tab_inner = tab.clone();
                    let method = cmd.method.clone();
                    let params = cmd.params.clone();
                    let res = tokio::task::spawn_blocking(move || {
                        Self::dispatch_tab_command(
                            rt_inner.as_ref(),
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
            Ok(Diagnosis {
                login_pending: false,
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
