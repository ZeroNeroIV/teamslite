#![forbid(unsafe_code)]

//! Specialized out-of-process TeamsWeb micro-engine (`teamslite-runtime`).

pub mod cookies;
pub mod crypto;
pub mod dom;
pub mod js;
pub mod layout;
pub mod net;
pub mod oauth;
pub mod worker;

pub use cookies::CookieJar;
pub use crypto::{CryptoError, random_bytes, seal_msal_entry, unseal_msal_entry};
pub use dom::{DomDocument, FormField, FormInfo};
pub use js::{JsEngine, JsError, TeamsJsEngine};
pub use layout::{LayoutBox, LayoutKind, compute_auth_layout};
pub use net::{
    BlockingRuntimeHttpClient, HttpFetcher, HttpResponse, MockHttpFetcher, MockHttpStep, NetError,
    RuntimeHttpClient, parse_set_cookie, validate_redirect_hop,
};
pub use oauth::{DEFAULT_TEAMS_CLIENT_ID, OAuthTokenCache};
pub use worker::RuntimeWorker;
