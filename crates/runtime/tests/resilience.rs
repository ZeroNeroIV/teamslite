use std::path::Path;

use runtime_host::{
    PROTOCOL_VERSION, PolicyCookie, RuntimeError, RuntimeHost, RuntimeTabHandle, SameSitePolicy,
    SessionBrowserRuntime,
};
use serde_json::json;
use url::Url;

#[test]
fn multi_profile_cookies_and_storage_are_strictly_isolated() {
    let worker_bin = Path::new(env!("CARGO_BIN_EXE_teamslite-runtime"));
    let profile_dir = tempfile::tempdir().unwrap();
    let host = RuntimeHost::spawn(worker_bin, profile_dir.path()).unwrap();

    let work_url = Url::parse("https://teams.cloud.microsoft/").unwrap();
    let personal_url = Url::parse("https://teams.live.com/").unwrap();

    let work_tab = host.open_session("work", &work_url).unwrap();
    let personal_tab = host.open_session("personal", &personal_url).unwrap();

    host.set_cookies(
        &work_tab,
        vec![PolicyCookie {
            name: "work_tok".into(),
            value: "work-secret".into(),
            domain: "teams.cloud.microsoft".into(),
            path: "/".into(),
            secure: true,
            http_only: false,
            same_site: SameSitePolicy::Lax,
            expires_unix: None,
        }],
    )
    .unwrap();

    host.set_cookies(
        &personal_tab,
        vec![PolicyCookie {
            name: "personal_tok".into(),
            value: "personal-secret".into(),
            domain: "teams.live.com".into(),
            path: "/".into(),
            secure: true,
            http_only: false,
            same_site: SameSitePolicy::Lax,
            expires_unix: None,
        }],
    )
    .unwrap();

    host.evaluate_script(&work_tab, r#"localStorage.setItem("acct", "work-acct")"#)
        .unwrap();
    host.evaluate_script(
        &personal_tab,
        r#"localStorage.setItem("acct", "personal-acct")"#,
    )
    .unwrap();

    // Cross-profile isolation: work cannot see personal cookies or storage.
    assert!(
        host.get_cookies(&work_tab, &personal_url)
            .unwrap()
            .is_empty()
    );
    assert!(
        host.get_cookies(&personal_tab, &work_url)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        host.evaluate_script(&work_tab, r#"localStorage.getItem("acct")"#)
            .unwrap(),
        json!("work-acct")
    );
    assert_eq!(
        host.evaluate_script(&personal_tab, r#"localStorage.getItem("acct")"#)
            .unwrap(),
        json!("personal-acct")
    );

    // Wiping work leaves personal completely intact.
    host.wipe_profile("work").unwrap();
    assert_eq!(
        host.evaluate_script(&personal_tab, r#"localStorage.getItem("acct")"#)
            .unwrap(),
        json!("personal-acct")
    );
    assert_eq!(
        host.get_cookies(&personal_tab, &personal_url)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn rejects_path_traversal_profile_ids() {
    let worker_bin = Path::new(env!("CARGO_BIN_EXE_teamslite-runtime"));
    let profile_dir = tempfile::tempdir().unwrap();
    let host = RuntimeHost::spawn(worker_bin, profile_dir.path()).unwrap();
    let origin = Url::parse("https://teams.cloud.microsoft/").unwrap();

    assert!(matches!(
        host.open_session("../escape", &origin),
        Err(RuntimeError::InvalidProfile(_))
    ));
    assert!(matches!(
        host.wipe_profile("a/b"),
        Err(RuntimeError::InvalidProfile(_))
    ));
}

#[test]
fn worker_handles_unknown_tab_and_recovers_across_respawn() {
    let worker_bin = Path::new(env!("CARGO_BIN_EXE_teamslite-runtime"));
    let profile_dir = tempfile::tempdir().unwrap();

    {
        let host = RuntimeHost::spawn(worker_bin, profile_dir.path()).unwrap();
        assert_eq!(host.ping().unwrap(), PROTOCOL_VERSION);

        let bogus = RuntimeTabHandle {
            tab_id: 9999,
            profile_id: "work".into(),
        };
        assert!(matches!(
            host.evaluate_script(&bogus, "1+1"),
            Err(RuntimeError::Worker { ref code, .. }) if code == "unknown_tab"
        ));
        // Worker remains healthy after error.
        assert_eq!(host.ping().unwrap(), PROTOCOL_VERSION);
    }

    // Respawning on the same profile directory succeeds cleanly.
    let host2 = RuntimeHost::spawn(worker_bin, profile_dir.path()).unwrap();
    assert_eq!(host2.ping().unwrap(), PROTOCOL_VERSION);
}
