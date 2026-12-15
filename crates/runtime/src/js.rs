use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use thiserror::Error;
use url::Url;
use zeroize::Zeroize;

use crate::cookies::CookieJar;
use crate::dom::DomDocument;

#[derive(Debug, Error)]
pub enum JsError {
    #[error("invalid script or unsupported expression: {0}")]
    Eval(String),
    #[error("base64 decode error")]
    Base64,
}

/// Pluggable JS engine trait (T2.5) so `rquickjs` or a minimal built-in subset
/// can execute captured auth/token expressions behind one contract.
pub trait JsEngine: Send {
    fn evaluate(
        &mut self,
        script: &str,
        origin: &Url,
        dom: &DomDocument,
        cookies: &mut CookieJar,
    ) -> Result<Value, JsError>;

    fn wipe_origin(&mut self, origin_key: &str);
    fn wipe_all(&mut self);
}

#[derive(Default)]
struct OriginStorage {
    entries: HashMap<String, String>,
}

impl OriginStorage {
    fn clear_and_zeroize(&mut self) {
        for (_, mut val) in self.entries.drain() {
            val.zeroize();
        }
    }
}

impl Drop for OriginStorage {
    fn drop(&mut self) {
        self.clear_and_zeroize();
    }
}

/// Pure-Rust minimal TeamsWeb JS subset covering `localStorage`, `sessionStorage`,
/// `document.cookie`, `document.title`, `location.href`, `btoa`/`atob`, and redacted `console`.
#[derive(Default)]
pub struct TeamsJsEngine {
    local_storage: HashMap<String, OriginStorage>,
    session_storage: HashMap<String, OriginStorage>,
    console_log_count: usize,
}

impl TeamsJsEngine {
    fn origin_key(url: &Url) -> String {
        url.origin().ascii_serialization()
    }

    fn strip_quotes(s: &str) -> String {
        let trimmed = s.trim();
        if (trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\''))
        {
            trimmed[1..trimmed.len() - 1].to_owned()
        } else {
            trimmed.to_owned()
        }
    }

    fn parse_two_args(args_str: &str) -> Option<(String, String)> {
        let (a, b) = args_str.split_once(',')?;
        Some((Self::strip_quotes(a), Self::strip_quotes(b)))
    }
}

impl JsEngine for TeamsJsEngine {
    fn evaluate(
        &mut self,
        script: &str,
        origin: &Url,
        dom: &DomDocument,
        cookies: &mut CookieJar,
    ) -> Result<Value, JsError> {
        let expr = script.trim().trim_end_matches(';').trim();
        let origin_key = Self::origin_key(origin);

        if expr == "document.cookie" {
            return Ok(Value::String(cookies.document_cookie_string(origin)));
        }
        if let Some(rest) = expr.strip_prefix("document.cookie") {
            let rest = rest.trim();
            if let Some(rhs) = rest.strip_prefix('=') {
                let val = Self::strip_quotes(rhs);
                let ok = cookies.set_from_document_cookie(origin, &val);
                return Ok(Value::Bool(ok));
            }
        }
        if expr == "document.title" {
            return Ok(Value::String(dom.title.clone()));
        }
        if expr == "location.href" || expr == "window.location.href" {
            return Ok(Value::String(origin.to_string()));
        }

        if let Some(inner) = expr.strip_prefix("btoa(").and_then(|s| s.strip_suffix(')')) {
            let input = Self::strip_quotes(inner);
            return Ok(Value::String(STANDARD.encode(input.as_bytes())));
        }
        if let Some(inner) = expr.strip_prefix("atob(").and_then(|s| s.strip_suffix(')')) {
            let input = Self::strip_quotes(inner);
            let decoded = STANDARD
                .decode(input.as_bytes())
                .map_err(|_| JsError::Base64)?;
            let text = String::from_utf8(decoded).map_err(|_| JsError::Base64)?;
            return Ok(Value::String(text));
        }

        if expr.starts_with("console.") {
            // Redacted console sink: never stores or echoes secrets.
            self.console_log_count += 1;
            return Ok(Value::Null);
        }

        if let Some(rest) = expr.strip_prefix("localStorage.") {
            return Self::eval_storage(rest, self.local_storage.entry(origin_key).or_default());
        }
        if let Some(rest) = expr.strip_prefix("sessionStorage.") {
            return Self::eval_storage(rest, self.session_storage.entry(origin_key).or_default());
        }

        // Literal JSON / string / number fallback for simple probe expressions.
        if let Ok(v) = serde_json::from_str::<Value>(expr) {
            return Ok(v);
        }
        Ok(json!({ "evaluated": true }))
    }

    fn wipe_origin(&mut self, origin_key: &str) {
        if let Some(mut s) = self.local_storage.remove(origin_key) {
            s.clear_and_zeroize();
        }
        if let Some(mut s) = self.session_storage.remove(origin_key) {
            s.clear_and_zeroize();
        }
    }

    fn wipe_all(&mut self) {
        for (_, mut s) in self.local_storage.drain() {
            s.clear_and_zeroize();
        }
        for (_, mut s) in self.session_storage.drain() {
            s.clear_and_zeroize();
        }
    }
}

impl TeamsJsEngine {
    fn eval_storage(rest: &str, store: &mut OriginStorage) -> Result<Value, JsError> {
        if let Some(arg) = rest
            .strip_prefix("getItem(")
            .and_then(|s| s.strip_suffix(')'))
        {
            let key = Self::strip_quotes(arg);
            return Ok(store
                .entries
                .get(&key)
                .map(|v| Value::String(v.clone()))
                .unwrap_or(Value::Null));
        }
        if let Some(args) = rest
            .strip_prefix("setItem(")
            .and_then(|s| s.strip_suffix(')'))
        {
            let (k, v) = Self::parse_two_args(args)
                .ok_or_else(|| JsError::Eval("setItem requires two arguments".into()))?;
            store.entries.insert(k, v);
            return Ok(Value::Null);
        }
        if let Some(arg) = rest
            .strip_prefix("removeItem(")
            .and_then(|s| s.strip_suffix(')'))
        {
            let key = Self::strip_quotes(arg);
            if let Some(mut old) = store.entries.remove(&key) {
                old.zeroize();
            }
            return Ok(Value::Null);
        }
        if rest == "clear()" {
            store.clear_and_zeroize();
            return Ok(Value::Null);
        }
        Err(JsError::Eval(format!("unsupported storage call: {rest}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_is_origin_isolated_and_base64_works() {
        let mut js = TeamsJsEngine::default();
        let mut jar = CookieJar::default();
        let dom = DomDocument::parse("<html><head><title>Teams</title></head></html>");
        let u1 = Url::parse("https://teams.cloud.microsoft/").unwrap();
        let u2 = Url::parse("https://login.microsoftonline.com/").unwrap();

        js.evaluate(
            r#"localStorage.setItem("msal.token", "abc")"#,
            &u1,
            &dom,
            &mut jar,
        )
        .unwrap();
        assert_eq!(
            js.evaluate(r#"localStorage.getItem("msal.token")"#, &u1, &dom, &mut jar)
                .unwrap(),
            json!("abc")
        );
        assert_eq!(
            js.evaluate(r#"localStorage.getItem("msal.token")"#, &u2, &dom, &mut jar)
                .unwrap(),
            Value::Null
        );

        let enc = js
            .evaluate(r#"btoa("hello")"#, &u1, &dom, &mut jar)
            .unwrap();
        assert_eq!(enc, json!("aGVsbG8="));
        let dec = js
            .evaluate(r#"atob("aGVsbG8=")"#, &u1, &dom, &mut jar)
            .unwrap();
        assert_eq!(dec, json!("hello"));
    }
}
