# TeamsLite Runtime Capability Matrix (T0.3)

**Architecture:** B1 — Native Core + Specialized `teamslite-runtime` micro-engine.  
**Rule:** `teamslite-runtime` is a Teams-specific, out-of-process, sandboxed web-surface micro-engine for captured Microsoft auth and embedded Teams surfaces only. It is **not** a general browser. Any expansion of the origin allowlist or web API surface requires ORCH Gate approval.

---

## 1. Origin & Navigation Allowlist

Only `https://` and `wss://` (no userinfo, no explicit non-standard port) on allowlisted Microsoft/Teams origins:

| Category | Allowlisted Origins / Patterns | Purpose |
|---|---|---|
| Identity & Auth | `https://login.microsoftonline.com`, `https://login.live.com` | Interactive sign-in, MFA, OAuth2 `/oauth2/v2.0/token`, `GetUserRealm.srf` |
| Work Teams App | `https://teams.cloud.microsoft`, `https://teams.microsoft.com`, `https://*.mcas.ms` | App bootstrap, `/api/authsvc/v1.0/authz`, MSAL `localStorage` |
| Personal Teams Free | `https://teams.live.com` | Consumer auth (`authz/consumer`, `imageauth/cookie`) & PageFetch fallback |
| Teams / M365 APIs & CDN (subresource/fetch) | `https://graph.microsoft.com`, `https://*.teams.microsoft.com`, `https://*.teams.office.com`, `https://*.office.com`, `https://*.office365.com`, `https://*.sharepoint.com`, `https://*.onedrive.com`, `https://*.skype.com`, `https://statics.teams.cdn.office.net` | Token-scoped API/fetch, SignalR/AugLoop/Trouter fallback |
| Federated Enterprise IdP (Auth-only, gated) | Explicit redirect chain initiated from `login.microsoftonline.com` during interactive sign-in | SAML/OIDC enterprise IdP login (e.g. ADFS/Okta/Ping) — **strictly interactive auth window only**, no persistent token/API access, cleared on redirect back to Microsoft |

**Hard Denials:**
- `http://`, `file://`, `javascript:`, `data:` top-level navigations, `about:` (except `about:blank` internal init), arbitrary external URLs (opened via OS `xdg-open` / `ShellExecuteW` only after user action), arbitrary file downloads, extensions, plugins.

---

## 2. Minimal Required Web APIs (Captured from `session`, `chatsvc`, `browser`, `webview`)

| Layer | Required Capability | Rationale / Observed Usage |
|---|---|---|
| **Network & Cookies** | `rustls` HTTPS loader, strict `https://` cookie jar, `SameSite` / `HttpOnly` / `Secure` / `Partitioned`, per-profile isolation, `msal.cache.encryption` 90-day persistence | ESTS auth cookies, MCAS proxy cookies, `msal.cache.encryption` (`crates/session/src/msal_key.rs`) |
| **HTML / DOM** | `html5ever` parser, minimal DOM tree (`document`, `window`, `Element`, `querySelector`/`All`, `createElement`, `appendChild`, `innerHTML`/`textContent`, form inputs, `addEventListener`, `dispatchEvent`, `MutationObserver`) | Microsoft login forms, MFA prompts, hidden auth iframes |
| **CSS / Layout / Paint** | Minimal CSS selector/cascade subset (flexbox, block/inline, basic positioning, colors/fonts/borders/inputs), `tiny-skia` + `cosmic-text` | Interactive Microsoft/IdP login & MFA UI rendering |
| **JS Engine (`JsEngine` trait)** | `rquickjs` behind `JsEngine` trait, ES2022+ (`Promise`, `async/await`, `JSON`, `Map`/`Set`, `Uint8Array`, `URL`, `URLSearchParams`) | MSAL.js, login page scripts, `crates/session/assets/{fetch,unseal}.js` |
| **Web Storage** | `localStorage`, `sessionStorage`, `document.cookie` (origin-scoped & policy-bound) | MSAL token & `active-account-filters` storage |
| **Fetch / XHR / WS** | `fetch()`, `XMLHttpRequest`, `Headers`, `Request`, `Response`, `WebSocket` (allowlist-enforced) | `fetch.js` token refresh, `authz`, SignalR (`Chathub`), AugLoop (`wss://augloop.office.com/`), `trouter.js` fallback |
| **WebCrypto & Encoding** | `crypto.getRandomValues`, `crypto.subtle` (`HKDF`, `AES-GCM`, `SHA-256`, `RSASSA-PKCS1-v1_5` / `ECDSA` if needed by MSAL), `TextEncoder`, `TextDecoder`, `atob`, `btoa` | `unseal.js` HKDF-SHA256 + AES-GCM decryption of MSAL `localStorage` |
| **Timers & Console** | `setTimeout`, `clearTimeout`, `setInterval`, `clearInterval`, `queueMicrotask`, `requestAnimationFrame` (stub/throttled), `console.{log,warn,error}` (redacted) | MSAL & login page execution |
| **Host Bridge** | Typed IPC equivalent of `TabChannel` (`evaluate`, `add_binding`, `bindingCalled`, `frameNavigated`, `getCookies`, `setCookies`) | Replaces CDP/BiDi/WebView2 in `session::Transport` |

---

## 3. Contract Draft: `SessionBrowserRuntime` (`crates/runtime-host`)

To replace `session::Transport` (`crates/session/src/transport.rs`) cleanly behind a feature/fallback flag:

```rust
pub trait SessionBrowserRuntime: Send + Sync {
    fn open_session(&self, profile: ProfileId, origin: AppOrigin) -> Result<RuntimeTabHandle, RuntimeError>;
    fn evaluate_script(&self, tab: &RuntimeTabHandle, script: &str) -> Result<serde_json::Value, RuntimeError>;
    fn register_binding(&self, tab: &RuntimeTabHandle, name: &str) -> Result<(), RuntimeError>;
    fn navigate(&self, tab: &RuntimeTabHandle, url: &Url) -> Result<(), RuntimeError>;
    fn get_cookies(&self, tab: &RuntimeTabHandle, origin: &Url) -> Result<Vec<PolicyCookie>, RuntimeError>;
    fn set_cookies(&self, tab: &RuntimeTabHandle, cookies: Vec<PolicyCookie>) -> Result<(), RuntimeError>;
    fn set_visible(&self, tab: &RuntimeTabHandle, visible: bool) -> Result<(), RuntimeError>;
    fn hold(&self, tab: &RuntimeTabHandle, held: bool) -> Result<(), RuntimeError>;
    fn wipe_profile(&self, profile: &ProfileId) -> Result<(), RuntimeError>;
}
```

*(Exact types implemented in `crates/runtime-host/src/{contract,protocol,policy,launcher,transport}.rs` and `crates/runtime/src/{cookies,dom,layout,js,worker,main}.rs` with `#![forbid(unsafe_code)]`.)*

---

## 4. Explicit v1 Exclusions

- Arbitrary website browsing, address bar, tabs, bookmarks, history UI
- Browser extensions, plugins, PDF viewer, download manager
- WebGL, WebGPU, WebRTC inside the runtime (calling stays native in `crates/calling`)
- Service Workers, IndexedDB (unless proven required by captured MSAL flow in T2.6), SharedArrayBuffer
- Full Teams web SPA compatibility (chat/UI is native GPUI)
