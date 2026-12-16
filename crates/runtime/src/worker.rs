use std::collections::HashMap;

use runtime_host::{
    HostRequest, InteractiveAuthState, IpcFormField, IpcFormInfo, OriginDecision, OriginPolicy,
    PROTOCOL_VERSION, WorkerResponse,
};
use url::Url;

use crate::cookies::CookieJar;
use crate::dom::DomDocument;
use crate::js::{JsEngine, TeamsJsEngine};
use crate::net::HttpFetcher;
use crate::oauth::OAuthTokenCache;

struct TabState {
    profile_id: String,
    url: Url,
    dom: DomDocument,
    visible: bool,
    held: bool,
}

#[derive(Default)]
struct ProfileState {
    cookies: CookieJar,
    js: TeamsJsEngine,
    oauth: OAuthTokenCache,
}

/// Worker-side state machine enforcing `OriginPolicy` as defense-in-depth
/// inside the out-of-process `teamslite-runtime` worker.
#[derive(Default)]
pub struct RuntimeWorker {
    policy: OriginPolicy,
    auth_state: InteractiveAuthState,
    fetcher: Option<Box<dyn HttpFetcher>>,
    next_tab_id: u64,
    profiles: HashMap<String, ProfileState>,
    tabs: HashMap<u64, TabState>,
}

impl RuntimeWorker {
    pub fn new() -> Self {
        Self {
            policy: OriginPolicy,
            auth_state: InteractiveAuthState::default(),
            fetcher: None,
            next_tab_id: 1,
            profiles: HashMap::new(),
            tabs: HashMap::new(),
        }
    }

    pub fn with_fetcher(fetcher: Box<dyn HttpFetcher>) -> Self {
        Self {
            fetcher: Some(fetcher),
            ..Self::new()
        }
    }

    pub fn tab_dom(&self, tab_id: u64) -> Option<&DomDocument> {
        self.tabs.get(&tab_id).map(|t| &t.dom)
    }

    fn err(code: &str, message: impl Into<String>) -> WorkerResponse {
        WorkerResponse::Error {
            code: code.to_owned(),
            message: message.into(),
        }
    }

    fn check_origin(&self, raw: &str) -> Result<Url, WorkerResponse> {
        let url = Url::parse(raw).map_err(|e| Self::err("invalid_url", e.to_string()))?;
        if self.policy.check_url(&url, Some(&self.auth_state)) == OriginDecision::Denied {
            return Err(Self::err(
                "origin_denied",
                format!(
                    "origin denied by worker policy: {}",
                    url.origin().ascii_serialization()
                ),
            ));
        }
        Ok(url)
    }

    /// Loads sanitized HTML into an existing tab (used by tests & auth fixtures).
    pub fn load_html(&mut self, tab_id: u64, html: &str) -> Result<(), WorkerResponse> {
        let tab = self
            .tabs
            .get_mut(&tab_id)
            .ok_or_else(|| Self::err("unknown_tab", format!("tab {tab_id} not found")))?;
        tab.dom = DomDocument::parse(html);
        Ok(())
    }

    pub fn handle(&mut self, req: HostRequest) -> (WorkerResponse, bool) {
        match req {
            HostRequest::Ping => (
                WorkerResponse::Pong {
                    protocol_version: PROTOCOL_VERSION,
                },
                false,
            ),
            HostRequest::OpenTab {
                profile_id,
                origin_url,
            } => {
                if let Err(e) = platform::validate_profile_id(&profile_id) {
                    return (Self::err("invalid_profile", e.to_string()), false);
                }
                let url = match self.check_origin(&origin_url) {
                    Ok(u) => u,
                    Err(e) => return (e, false),
                };
                self.profiles.entry(profile_id.clone()).or_default();
                let tab_id = self.next_tab_id;
                self.next_tab_id += 1;
                self.tabs.insert(
                    tab_id,
                    TabState {
                        profile_id,
                        url,
                        dom: DomDocument::default(),
                        visible: false,
                        held: false,
                    },
                );
                (WorkerResponse::TabOpened { tab_id }, false)
            }
            HostRequest::Navigate { tab_id, url } => {
                let parsed = match self.check_origin(&url) {
                    Ok(u) => u,
                    Err(e) => return (e, false),
                };
                let Some(profile_id) = self.tabs.get(&tab_id).map(|t| t.profile_id.clone()) else {
                    return (
                        Self::err("unknown_tab", format!("tab {tab_id} not found")),
                        false,
                    );
                };
                if let Some(fetcher) = &self.fetcher {
                    let profile = self.profiles.entry(profile_id).or_default();
                    match fetcher.fetch_get(
                        &parsed,
                        &mut profile.cookies,
                        &self.policy,
                        &mut self.auth_state,
                    ) {
                        Ok(resp) => {
                            let tab = self.tabs.get_mut(&tab_id).expect("tab exists");
                            tab.url = resp.final_url.clone();
                            let html = String::from_utf8_lossy(&resp.body);
                            tab.dom = DomDocument::parse(&html);
                            let title = if tab.dom.title.is_empty() {
                                tab.url.host_str().unwrap_or("TeamsLite").to_owned()
                            } else {
                                tab.dom.title.clone()
                            };
                            return (
                                WorkerResponse::Navigated {
                                    url: tab.url.to_string(),
                                    title,
                                },
                                false,
                            );
                        }
                        Err(e) => {
                            return (Self::err("net_error", e.to_string()), false);
                        }
                    }
                }
                let tab = self.tabs.get_mut(&tab_id).expect("tab exists");
                tab.url = parsed.clone();
                let title = if tab.dom.title.is_empty() {
                    parsed.host_str().unwrap_or("TeamsLite").to_owned()
                } else {
                    tab.dom.title.clone()
                };
                (
                    WorkerResponse::Navigated {
                        url: parsed.to_string(),
                        title,
                    },
                    false,
                )
            }
            HostRequest::GetDomForms { tab_id } => {
                let Some(tab) = self.tabs.get(&tab_id) else {
                    return (
                        Self::err("unknown_tab", format!("tab {tab_id} not found")),
                        false,
                    );
                };
                let forms = tab
                    .dom
                    .forms
                    .iter()
                    .map(|f| IpcFormInfo {
                        action: f.action.clone(),
                        method: f.method.clone(),
                        fields: f
                            .fields
                            .iter()
                            .map(|field| IpcFormField {
                                name: field.name.clone(),
                                input_type: field.input_type.clone(),
                                value: field.value.clone(),
                            })
                            .collect(),
                    })
                    .collect();
                (
                    WorkerResponse::DomForms {
                        title: tab.dom.title.clone(),
                        forms,
                    },
                    false,
                )
            }
            HostRequest::SubmitForm {
                tab_id,
                form_index,
                fields,
            } => {
                let Some((profile_id, tab_url, form)) = self.tabs.get(&tab_id).and_then(|t| {
                    t.dom
                        .forms
                        .get(form_index)
                        .cloned()
                        .map(|f| (t.profile_id.clone(), t.url.clone(), f))
                }) else {
                    return (
                        Self::err(
                            "unknown_form",
                            format!("tab {tab_id} or form {form_index} not found"),
                        ),
                        false,
                    );
                };
                let target_url = if form.action.is_empty() {
                    tab_url.clone()
                } else {
                    match tab_url.join(&form.action) {
                        Ok(u) => u,
                        Err(e) => return (Self::err("invalid_url", e.to_string()), false),
                    }
                };
                if self.policy.check_url(&target_url, Some(&self.auth_state))
                    == OriginDecision::Denied
                {
                    return (
                        Self::err(
                            "origin_denied",
                            format!(
                                "form action denied by worker policy: {}",
                                target_url.origin().ascii_serialization()
                            ),
                        ),
                        false,
                    );
                }

                // Merge hidden form fields with caller-supplied overrides.
                let mut merged: Vec<(String, String)> = form
                    .fields
                    .iter()
                    .filter(|f| f.input_type == "hidden" && !f.name.is_empty())
                    .map(|f| (f.name.clone(), f.value.clone()))
                    .collect();
                for sub in &fields {
                    if let Some(existing) = merged.iter_mut().find(|(k, _)| k == &sub.name) {
                        existing.1 = sub.value.clone();
                    } else {
                        merged.push((sub.name.clone(), sub.value.clone()));
                    }
                }

                let Some(fetcher) = &self.fetcher else {
                    return (
                        Self::err("no_fetcher", "HTTP fetcher is not enabled in worker"),
                        false,
                    );
                };
                let profile = self.profiles.entry(profile_id).or_default();
                let outcome = if form.method == "get" {
                    fetcher.fetch_get(
                        &target_url,
                        &mut profile.cookies,
                        &self.policy,
                        &mut self.auth_state,
                    )
                } else {
                    fetcher.fetch_post_form(
                        &target_url,
                        &merged,
                        &mut profile.cookies,
                        &self.policy,
                        &mut self.auth_state,
                    )
                };
                match outcome {
                    Ok(resp) => {
                        let tab = self.tabs.get_mut(&tab_id).expect("tab exists");
                        tab.url = resp.final_url.clone();
                        let html = String::from_utf8_lossy(&resp.body);
                        tab.dom = DomDocument::parse(&html);
                        let title = if tab.dom.title.is_empty() {
                            tab.url.host_str().unwrap_or("TeamsLite").to_owned()
                        } else {
                            tab.dom.title.clone()
                        };
                        (
                            WorkerResponse::Navigated {
                                url: tab.url.to_string(),
                                title,
                            },
                            false,
                        )
                    }
                    Err(e) => (Self::err("net_error", e.to_string()), false),
                }
            }
            HostRequest::Evaluate { tab_id, script } => {
                let Some(tab) = self.tabs.get(&tab_id) else {
                    return (
                        Self::err("unknown_tab", format!("tab {tab_id} not found")),
                        false,
                    );
                };
                let profile = self.profiles.entry(tab.profile_id.clone()).or_default();
                match profile
                    .js
                    .evaluate(&script, &tab.url, &tab.dom, &mut profile.cookies)
                {
                    Ok(value) => (WorkerResponse::Evaluated { value }, false),
                    Err(e) => (Self::err("js_error", e.to_string()), false),
                }
            }
            HostRequest::GetCookies { tab_id, origin_url } => {
                let url = match self.check_origin(&origin_url) {
                    Ok(u) => u,
                    Err(e) => return (e, false),
                };
                let Some(tab) = self.tabs.get(&tab_id) else {
                    return (
                        Self::err("unknown_tab", format!("tab {tab_id} not found")),
                        false,
                    );
                };
                let profile = self.profiles.entry(tab.profile_id.clone()).or_default();
                let cookies = profile.cookies.get_for_origin(&url, true);
                (WorkerResponse::Cookies { cookies }, false)
            }
            HostRequest::SetCookies { tab_id, cookies } => {
                let Some(tab) = self.tabs.get(&tab_id) else {
                    return (
                        Self::err("unknown_tab", format!("tab {tab_id} not found")),
                        false,
                    );
                };
                let profile = self.profiles.entry(tab.profile_id.clone()).or_default();
                for cookie in cookies {
                    profile.cookies.set(cookie, Some(&tab.url));
                }
                (WorkerResponse::Ok, false)
            }
            HostRequest::SetVisible { tab_id, visible } => {
                let Some(tab) = self.tabs.get_mut(&tab_id) else {
                    return (
                        Self::err("unknown_tab", format!("tab {tab_id} not found")),
                        false,
                    );
                };
                tab.visible = visible;
                (WorkerResponse::Ok, false)
            }
            HostRequest::Hold { tab_id, held } => {
                let Some(tab) = self.tabs.get_mut(&tab_id) else {
                    return (
                        Self::err("unknown_tab", format!("tab {tab_id} not found")),
                        false,
                    );
                };
                tab.held = held;
                (WorkerResponse::Ok, false)
            }
            HostRequest::WipeProfile { profile_id } => {
                if let Some(profile) = self.profiles.get_mut(&profile_id) {
                    profile.cookies.clear();
                    profile.js.wipe_all();
                    profile.oauth.clear();
                }
                self.tabs.retain(|_, t| t.profile_id != profile_id);
                (WorkerResponse::Ok, false)
            }
            HostRequest::StartDeviceAuth {
                profile_id,
                authority,
                client_id,
                scope,
            } => {
                if let Err(e) = platform::validate_profile_id(&profile_id) {
                    return (Self::err("invalid_profile", e.to_string()), false);
                }
                let Some(fetcher) = self.fetcher.as_deref() else {
                    return (
                        Self::err("no_fetcher", "network fetcher unavailable in worker"),
                        false,
                    );
                };
                match crate::oauth::start_device_auth(
                    fetcher,
                    &self.policy,
                    &authority,
                    &client_id,
                    &scope,
                ) {
                    Ok(prompt) => (WorkerResponse::DeviceAuthStarted(prompt), false),
                    Err(msg) => (Self::err("device_auth_failed", msg), false),
                }
            }
            HostRequest::PollDeviceAuth {
                profile_id,
                authority,
                client_id,
                device_code,
            } => {
                if let Err(e) = platform::validate_profile_id(&profile_id) {
                    return (Self::err("invalid_profile", e.to_string()), false);
                }
                let Some(fetcher) = self.fetcher.as_deref() else {
                    return (
                        Self::err("no_fetcher", "network fetcher unavailable in worker"),
                        false,
                    );
                };
                let profile = self.profiles.entry(profile_id).or_default();
                match crate::oauth::poll_device_auth(
                    fetcher,
                    &self.policy,
                    &mut profile.oauth,
                    &authority,
                    &client_id,
                    &device_code,
                ) {
                    Ok(status) => (WorkerResponse::DeviceAuthPolled(status), false),
                    Err(msg) => (Self::err("device_poll_failed", msg), false),
                }
            }
            HostRequest::RestoreRefreshToken {
                profile_id,
                client_id,
                tenant_id,
                refresh_token,
            } => {
                if let Err(e) = platform::validate_profile_id(&profile_id) {
                    return (Self::err("invalid_profile", e.to_string()), false);
                }
                let profile = self.profiles.entry(profile_id).or_default();
                profile.oauth.restore(client_id, tenant_id, refresh_token);
                (WorkerResponse::Ok, false)
            }
            HostRequest::AcquireToken {
                profile_id,
                resource,
                scope,
                tenant,
                margin_ms,
                force_refresh,
                nested_app,
            } => {
                if let Err(e) = platform::validate_profile_id(&profile_id) {
                    return (Self::err("invalid_profile", e.to_string()), false);
                }
                let Some(fetcher) = self.fetcher.as_deref() else {
                    return (
                        Self::err("no_fetcher", "network fetcher unavailable in worker"),
                        false,
                    );
                };
                let profile = self.profiles.entry(profile_id).or_default();
                match crate::oauth::acquire_token(
                    fetcher,
                    &self.policy,
                    &mut profile.oauth,
                    &resource,
                    &scope,
                    tenant.as_deref(),
                    margin_ms,
                    force_refresh,
                    nested_app.as_ref(),
                ) {
                    Ok(res) => (WorkerResponse::TokenAcquired(res), false),
                    Err(refresh_error) => {
                        (WorkerResponse::TokenUnavailable { refresh_error }, false)
                    }
                }
            }
            HostRequest::Shutdown => (WorkerResponse::Ok, true),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_enforces_origin_allowlist_and_wipes_profile() {
        let mut worker = RuntimeWorker::new();
        let (resp, _) = worker.handle(HostRequest::OpenTab {
            profile_id: "work".into(),
            origin_url: "https://evil.example/".into(),
        });
        assert!(matches!(resp, WorkerResponse::Error { code, .. } if code == "origin_denied"));

        let (resp, _) = worker.handle(HostRequest::OpenTab {
            profile_id: "work".into(),
            origin_url: "https://teams.cloud.microsoft/".into(),
        });
        let WorkerResponse::TabOpened { tab_id } = resp else {
            panic!("expected TabOpened");
        };

        let (resp, _) = worker.handle(HostRequest::Evaluate {
            tab_id,
            script: r#"localStorage.setItem("k", "v")"#.into(),
        });
        assert!(matches!(resp, WorkerResponse::Evaluated { .. }));

        let (resp, _) = worker.handle(HostRequest::WipeProfile {
            profile_id: "work".into(),
        });
        assert!(matches!(resp, WorkerResponse::Ok));

        let (resp, _) = worker.handle(HostRequest::Evaluate {
            tab_id,
            script: r#"localStorage.getItem("k")"#.into(),
        });
        assert!(matches!(resp, WorkerResponse::Error { code, .. } if code == "unknown_tab"));
    }
}
