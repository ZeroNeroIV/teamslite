# TeamsLite Threat Model (T0.4)

Grounded in `danieldaeschle/rusty-teams` (`7210e57d`) codebase inspection.

---

## 1. Assets to Protect

1. **Refresh / Session Secrets:** ESTS session cookies, `msal.cache.encryption` key, MSAL `RefreshToken` entries, D-Bus PRT SSO cookies (`x-ms-RefreshTokenCredential`), Google Calendar refresh tokens & OAuth client secret, CalDAV app passwords, local MCP bearer token.
2. **Short-lived Access Tokens:** Bearer tokens for `graph.microsoft.com`, `ic3.teams.office.com`, `api.spaces.skype.com`, `presence.teams.microsoft.com`, `substrate.office.com`, `augloop.office.com`, and `X-Skypetoken`.
3. **User & Org Data:** SQLite message/chat cache (`cache*.sqlite3`), attachment downloads, call reports/dumps, diagnostics logs, clipboard/notifications.

---

## 2. Upstream Security Baseline & Observed Gaps

| Area | Upstream State (`rusty-teams`) | Gap / Risk for TeamsLite |
|---|---|---|
| **Browser/Runtime Isolation** | Spawns full external Chromium/Firefox (`crates/browser`) or in-process Edge WebView2 (`crates/webview`). | Large general-browser attack surface; WebView2 runs in-process/shared model; external browser dependency. |
| **Token & Secret Storage** | `NativeHttp` holds access tokens in memory (`Mutex<HashMap>`). Google/CalDAV secrets use OS `keyring`. **Gap:** Local MCP bearer token (`"agents.token"`) is stored in plaintext in SQLite `meta` (`crates/mcp/src/settings.rs`). | Plaintext secret in SQLite; `msal.cache.encryption` + MSAL `localStorage` rely on browser profile permissions rather than OS keyring wrapping. |
| **Memory Zeroization** | `zeroize` is now used for `HeldToken` (`session`), `GoogleTokenSet` (`store`), `GoogleOAuth`/`AuthPending`/`TokenBundle` (`chatsvc`), `McpEndpoint` (`mcp`), and `platform::MemorySecretStore`. | Extend `zeroize` to any new runtime/IPC token buffers in WS2. |
| **Debug / Log Redaction** | `SsoCookie`, `PeerToken`, `RelayCredentials`, `RequestTrace`, `Scrubber`, `GoogleTokenSet`, `GoogleAccount`, `GoogleOAuth`, `AuthPending`, `TokenBundle`, and `McpEndpoint` all redact secrets in `Debug`. | Maintain automated redaction tests for any new secret structs. |
| **Sign-Out Wipe** | `crates/app/src/sign_out.rs` wipes `cache*.sqlite3`, profiles, CalDAV/Google Calendar keyring entries, `rusty-teams.google-oauth` client secret, and `runtime-profile*` directories. | Verify end-to-end wipe against `teamslite-runtime` profiles in WS2/M6. |
| **TLS & Network** | `rustls` everywhere (no `native-tls`, no `danger_accept_invalid_certs`), `MICROSOFT_HOSTS` allowlist in `trusted_url.rs`. | Good baseline; must be preserved and enforced inside `teamslite-runtime` IPC broker. |
| **`unsafe` Code** | `store`, `session`, `core` have **zero** `unsafe`. `browser` has 1 (`libc::kill`). `webview` (Win32/COM), `app` (`mpv_ffi`, `mermaid` `GlobalAlloc`, `mac_terminate`), `app-base` (platform shims), and `calling` (audio/video/devices) have `unsafe`. | Must enforce `#[forbid(unsafe_code)]` in `core`, `auth`, `storage`, `net`, `runtime-host`, and `app` UI layers; isolate audited `unsafe` to FFI/sandbox leaves. |
| **Supply Chain / CI** | No `cargo audit` or `cargo deny` in `.github/workflows/test.yml`. | Vulnerable or unvetted dependencies can slip in unnoticed. |

---

## 3. Threat Scenarios & Mandatory Controls

| Threat | Attack Vector | Mandatory Control |
|---|---|---|
| **T1: Malicious Web Content / RCE in Runtime** | Compromised page, XSS, or parser bug in HTML/CSS/JS | Run `teamslite-runtime` **out-of-process** and **sandboxed** (Linux: user/mount/net/PID namespaces + seccomp-bpf + Landlock; Windows: restricted token + Job object + AppContainer where feasible). Zero direct filesystem, keyring, or SQLite access. |
| **T2: Arbitrary Navigation / Phishing / Data Exfil** | Redirect to attacker origin, `javascript:` URI, unexpected `fetch()` | Enforce strict origin allowlist (`docs/runtime-matrix.md`) in **both** `teamslite-runtime` and `teamslite-runtime-host` IPC broker. Block downloads and `javascript:`/`file:`/`data:` top-level loads. |
| **T3: Token / Cookie Theft from Disk or Memory** | Reading cache DBs, logs, crash dumps, or freed memory | Refresh/wrap secrets in OS keyring only; access tokens memory-only with `zeroize::ZeroizeOnDrop`; `0600`/`0700` (Unix) and user-only ACLs (Windows) on data dir; disable core dumps where feasible; remove `#[derive(Debug)]` from all secret structs and add redaction tests. |
| **T4: Log / Diagnostics / Notification / Clipboard Leakage** | Support bundle, `diagnostics.log`, `crash.log`, toast text | Default-off diagnostics; mandatory `Scrubber::scrub` on support bundles; automated CI tests asserting no JWT/Bearer/cookie/refresh token appears in logs or diagnostics exports. |
| **T5: MITM / TLS Downgrade** | Insecure redirect or invalid certificate | `rustls` with OS/webpki roots, TLS 1.2+, zero `danger_accept_invalid_certs`, reject HTTPS->HTTP redirects on credentialed flows. |
| **T6: Supply-Chain / Unsafe Memory Corruption** | Vulnerable crate or UB in `unsafe` code | `cargo audit` + `cargo deny` in PR CI; `#![forbid(unsafe_code)]` in core/auth/storage/net/runtime-host; fuzzing (`cargo-fuzz` + ASAN) on HTML/CSS/URL/IPC parsers. |

---

## 4. Security Release Gates (Required for G5/G6)

- [x] `teamslite-runtime` runs out-of-process with OS sandbox restrictions (`crates/runtime-sandbox`: Windows Job Object `ActiveProcessLimit=1` + UI restrictions; Linux `prctl` `NO_NEW_PRIVS` + `PR_SET_DUMPABLE=0` + `RLIMIT_CORE=0` + Landlock ABI v1; seccomp-bpf next).
- [x] Origin allowlist enforced in runtime + IPC broker (`OriginPolicy` + `validate_redirect_hop` + `proptest` suites).
- [ ] Zero tokens/cookies/PII in logs, diagnostics bundles, or crash dumps (automated redaction tests).
- [ ] Refresh secrets in OS keyring only; access tokens memory-only + `zeroize` (`HeldToken`, `GoogleTokenSet`, `TokenBundle`, `McpEndpoint`, `PolicyCookie`, `crypto::unseal_msal_entry` done).
- [ ] Sign-out wipe verified (keyring + DBs + runtime profile + cache).
- [x] `cargo audit` and `cargo deny` configured in CI (`deny.toml` + `.github/workflows/test.yml`).
- [ ] Fuzz/ASAN budget clean on runtime parsers & IPC deserializer (`fuzz/` targets `ipc_frame`, `origin_policy`, `html_dom` added; nightly ASAN run pending).
