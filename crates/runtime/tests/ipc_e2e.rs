use std::path::Path;
use std::sync::Arc;

use runtime_host::{
    PROTOCOL_VERSION, PolicyCookie, RuntimeError, RuntimeHost, RuntimeTransport, SameSitePolicy,
    SessionBrowserRuntime,
};
use serde_json::json;
use session::{App, Transport};
use url::Url;

#[test]
fn out_of_process_runtime_enforces_policy_cookies_storage_and_wipe() {
    let worker_bin = Path::new(env!("CARGO_BIN_EXE_teamslite-runtime"));
    let profile_dir = tempfile::tempdir().unwrap();
    let host = RuntimeHost::spawn(worker_bin, profile_dir.path()).unwrap();

    assert_eq!(host.ping().unwrap(), PROTOCOL_VERSION);

    let login_url = Url::parse("https://login.microsoftonline.com/").unwrap();
    let tab = host.open_session("work", &login_url).unwrap();

    let evil_url = Url::parse("https://evil.example/").unwrap();
    assert!(matches!(
        host.navigate(&tab, &evil_url),
        Err(RuntimeError::OriginDenied(_))
    ));

    let teams_url = Url::parse("https://teams.cloud.microsoft/v2/").unwrap();
    let title = host.navigate(&tab, &teams_url).unwrap();
    assert_eq!(title, "teams.cloud.microsoft");

    let (_dom_title, forms) = host.get_dom_forms(&tab).unwrap();
    assert!(forms.is_empty());

    host.set_cookies(
        &tab,
        vec![
            PolicyCookie {
                name: "ESTSAUTHPERSISTENT".into(),
                value: "ests-secret".into(),
                domain: "teams.cloud.microsoft".into(),
                path: "/".into(),
                secure: true,
                http_only: true,
                same_site: SameSitePolicy::None,
                expires_unix: None,
            },
            PolicyCookie {
                name: "msal.cache.encryption".into(),
                value: "msal-key-123".into(),
                domain: "teams.cloud.microsoft".into(),
                path: "/".into(),
                secure: true,
                http_only: false,
                same_site: SameSitePolicy::Lax,
                expires_unix: None,
            },
        ],
    )
    .unwrap();

    let cookies = host.get_cookies(&tab, &teams_url).unwrap();
    assert_eq!(cookies.len(), 2);

    let doc_cookie = host.evaluate_script(&tab, "document.cookie").unwrap();
    let doc_cookie_str = doc_cookie.as_str().unwrap();
    assert!(doc_cookie_str.contains("msal.cache.encryption=msal-key-123"));
    assert!(!doc_cookie_str.contains("ests-secret"));

    host.evaluate_script(&tab, r#"localStorage.setItem("msal.id", "val1")"#)
        .unwrap();
    assert_eq!(
        host.evaluate_script(&tab, r#"localStorage.getItem("msal.id")"#)
            .unwrap(),
        json!("val1")
    );
    assert_eq!(
        host.evaluate_script(&tab, r#"btoa("teams")"#).unwrap(),
        json!("dGVhbXM=")
    );

    host.wipe_profile("work").unwrap();
}

#[tokio::test]
async fn runtime_transport_bridges_session_to_live_worker() {
    let worker_bin = Path::new(env!("CARGO_BIN_EXE_teamslite-runtime"));
    let profile_dir = tempfile::tempdir().unwrap();
    let host = Arc::new(RuntimeHost::spawn(worker_bin, profile_dir.path()).unwrap());

    let transport = RuntimeTransport::new(host, "work");
    transport.check().await.unwrap();

    let (control, _events) = transport.open(App::Teams, false).await.unwrap().unwrap();
    let res = control
        .call(
            "Runtime.evaluate",
            json!({ "expression": r#"atob("dGVhbXM=")"# }),
        )
        .await
        .unwrap();
    assert_eq!(res["result"]["value"], json!("teams"));
    assert!(transport.diagnose().await.unwrap().app_tab_open);
}
