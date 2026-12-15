use proptest::prelude::*;
use runtime_host::{HostRequest, OriginPolicy, PolicyCookie, SameSitePolicy, decode_frame};

proptest! {
    #[test]
    fn non_https_schemes_always_denied(
        scheme in prop_oneof![Just("http"), Just("ftp"), Just("file"), Just("javascript"), Just("data")],
        host in "[a-z]{3,12}\\.(com|microsoft\\.com|example)",
    ) {
        let policy = OriginPolicy;
        let url = format!("{scheme}://{host}/path");
        prop_assert!(!policy.is_allowed(&url, None));
    }

    #[test]
    fn arbitrary_non_microsoft_hosts_denied(
        sub in "[a-z0-9]{2,10}",
        tld in prop_oneof![Just("example"), Just("invalid"), Just("test"), Just("evil.com")],
    ) {
        let policy = OriginPolicy;
        let url = format!("https://{sub}.{tld}/");
        prop_assert!(!policy.is_allowed(&url, None));
    }

    #[test]
    fn cookie_debug_never_leaks_value(
        name in "[A-Za-z0-9_.-]{1,24}",
        secret in "[A-Za-z0-9_=-]{8,48}",
    ) {
        let cookie = PolicyCookie {
            name,
            value: secret.clone(),
            domain: "teams.cloud.microsoft".into(),
            path: "/".into(),
            secure: true,
            http_only: true,
            same_site: SameSitePolicy::None,
            expires_unix: None,
        };
        let dbg = format!("{cookie:?}");
        prop_assert!(!dbg.contains(&secret));
    }

    #[test]
    fn ipc_decode_never_panics_on_arbitrary_input(raw in "\\PC{0,512}") {
        let _ = decode_frame::<HostRequest>(&raw);
    }
}
