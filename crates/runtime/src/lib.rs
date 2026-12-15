#![forbid(unsafe_code)]

//! Specialized out-of-process TeamsWeb micro-engine (`teamslite-runtime`).

pub mod cookies;
pub mod dom;
pub mod js;
pub mod layout;
pub mod worker;

pub use cookies::CookieJar;
pub use dom::{DomDocument, FormField, FormInfo};
pub use js::{JsEngine, JsError, TeamsJsEngine};
pub use layout::{LayoutBox, LayoutKind, compute_auth_layout};
pub use worker::RuntimeWorker;
