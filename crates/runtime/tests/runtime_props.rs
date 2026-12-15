use proptest::prelude::*;
use runtime::{CookieJar, DomDocument, compute_auth_layout};
use runtime_host::{PolicyCookie, SameSitePolicy};
use url::Url;

proptest! {
    #[test]
    fn html_parser_and_layout_never_panic(html in "\\PC{0,1024}") {
        let dom = DomDocument::parse(&html);
        let boxes = compute_auth_layout(&dom, 800.0);
        prop_assert!(boxes.iter().all(|b| b.width >= 0.0 && b.height >= 0.0));
    }

    #[test]
    fn http_only_cookie_never_leaks_to_document_cookie(
        name in "[A-Za-z][A-Za-z0-9_]{2,16}",
        secret in "[A-Za-z0-9]{10,40}",
    ) {
        let mut jar = CookieJar::default();
        let origin = Url::parse("https://login.microsoftonline.com/common/login").unwrap();
        let inserted = jar.set(
            PolicyCookie {
                name,
                value: secret.clone(),
                domain: "login.microsoftonline.com".into(),
                path: "/".into(),
                secure: true,
                http_only: true,
                same_site: SameSitePolicy::None,
                expires_unix: None,
            },
            Some(&origin),
        );
        prop_assert!(inserted);
        let js_cookie = jar.document_cookie_string(&origin);
        prop_assert!(!js_cookie.contains(&secret));
    }
}
