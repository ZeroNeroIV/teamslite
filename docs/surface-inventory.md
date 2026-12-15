# TeamsLite Surface Inventory (T0.2)

Sanitized inventory of Microsoft Teams auth, chat, Graph, realtime, calling, and browser/webview surfaces observed in `danieldaeschle/rusty-teams` (`7210e57d`). No real tenant IDs, user IDs, tokens, or PII are included.

---

## 1. Web & Auth Origins

| Category | Origins / Hosts | Source |
|---|---|---|
| Work Teams app | `https://teams.cloud.microsoft`, `https://teams.microsoft.com`, `*.mcas.ms` (Defender for Cloud Apps proxy) | `crates/session/src/app.rs`, `crates/browser/src/targets.rs` |
| Personal Teams Free | `https://teams.live.com` | `crates/session/src/app.rs`, `crates/chatsvc/src/personal/hosts.rs` |
| Identity / Login | `https://login.microsoftonline.com`, `https://login.live.com` | `crates/session/src/app.rs` (`LOGIN_ORIGINS`), `crates/browser/src/targets.rs` (`LOGIN_HOSTS`) |
| Credential Trust Allowlist | `microsoft.com`, `cloud.microsoft`, `microsoft365.com`, `microsoftonline.com`, `office.com`, `office.net`, `office365.com`, `skype.com`, `sharepoint.com`, `onedrive.com`, `live.com`, `mcas.ms` | `crates/session/src/trusted_url.rs` (`MICROSOFT_HOSTS`, `https://` or `wss://` only, no userinfo/explicit port) |
| Retired Hosts (closed on dedupe) | `outlook.office.com`, `outlook.cloud.microsoft` | `crates/browser/src/targets.rs` (`RETIRED_HOSTS`) |

---

## 2. Authentication & Token Acquisition Surfaces

| Flow | Endpoint / Mechanism | Source | Notes |
|---|---|---|---|
| User realm discovery | `GET https://login.microsoftonline.com/GetUserRealm.srf?login=<email>&json=1` | `crates/session/src/user_realm.rs` | Determines managed vs federated realm |
| OAuth2 token refresh | `POST https://login.microsoftonline.com/<tenant\|organizations\|consumers>/oauth2/v2.0/token` | `crates/session/assets/fetch.js` | `grant_type=refresh_token` + optional NAA (`client_id`, `brk_client_id`, `redirect_uri`, `brk_redirect_uri`) |
| MSAL localStorage cache | `localStorage` entries + `msal.cache.encryption` cookie | `crates/session/assets/unseal.js`, `crates/session/src/msal_key.rs` | WebCrypto HKDF-SHA256 + AES-GCM unsealing; cookie persisted with 90-day expiry (`KEY_LIFETIME_SECS`) |
| Linux D-Bus broker SSO | `com.microsoft.identity.broker1` (`getAccounts`, `acquirePrtSsoCookie`), CDP `Fetch.enable` on `https://login.microsoftonline.com/*` | `crates/browser/src/broker.rs`, `broker_sso.rs` | Injects `x-ms-RefreshTokenCredential` |
| Windows WebView2 OS SSO | `ICoreWebView2EnvironmentOptions::set_allow_single_sign_on_using_os_primary_account` | `crates/webview/src/host.rs` | Uses Windows primary account SSO |
| Work Authz / SkypeToken | `POST https://teams.cloud.microsoft/api/authsvc/v1.0/authz` | `crates/chatsvc/assets/skype_token.js`, `discover_host.js`, `presence_base.js` | Bearer for `https://api.spaces.skype.com` -> returns `tokens.skypeToken` + `regionGtms` |
| Personal Authz & Image Cookie | `POST https://teams.live.com/api/auth/v2.0/authz/consumer`, `POST https://teams.live.com/api/mt/beta/imageauth/cookie` | `crates/chatsvc/assets/personal_cookie_fetch.js` | Executed in-page (`TokenTransport::PageFetch`) |

### Token Resource Scopes (`crates/session/src/scope.rs`, `chatsvc`, `calling`)
- `https://graph.microsoft.com` (`GRAPH`)
- `https://ic3.teams.office.com` (`IC3`, `Teams.AccessAsUser.All`)
- `https://presence.teams.microsoft.com` (`PRESENCE`, `.default` / `user_impersonation`)
- `https://api.spaces.skype.com` (`SPACES`, `authorization.readwrite` / `user_impersonation`)
- `https://chatsvcagg.teams.microsoft.com` (`CSA_RESOURCE`, `user_impersonation`)
- `https://uis.teams.microsoft.com` (`NSS_RESOURCE`, `user_impersonation`)
- `https://substrate.office.com` (`SUBSTRATE`, `SubstrateSearch-Internal.ReadWrite`)
- `https://substrate.office.com/sydney` (`SYDNEY_RESOURCE`, `sydney.readwrite` via NestedApp `COPILOT_APP`)
- `https://augloop.office.com/v2` (`AUGLOOP_RESOURCE`, `.default`)
- `https://templates.teams.microsoft.com` (`PROVISIONING_RESOURCE`, `.default`)
- SharePoint/OneDrive site origins (`.default` for meeting recordings/transcripts)

---

## 3. Chat, Graph & Service API Surfaces

| Service | Base URL / Endpoints | Transport | Source |
|---|---|---|---|
| Work Chatsvc | `https://teams.cloud.microsoft/api/chatsvc/{region}/v1/users/ME/{conversations,threads,drafts,properties,agents}` | `Session` (`NativeHttp` + `SkypeTokenTransport`) | `crates/chatsvc/src/*` |
| Work CSA | `https://teams.cloud.microsoft/api/csa/{region}/api/v1/teams/users/me...` | `Session` (`CsaTransport`) | `crates/chatsvc/src/pins/transport.rs` |
| Middle-tier (`/api/mt/`) | `https://teams.cloud.microsoft/api/mt/{region}/beta/...` (calendar, tenants, short profile, giphy, language/sound settings, channel admin, cards, fluidboard) | `Session` | `crates/chatsvc/src/*` |
| NSS | `https://teams.cloud.microsoft/api/nss/{region}/v1/me/notificationSettings/channels/batch` | `Session` | `crates/chatsvc/src/channel_notifications.rs` |
| Fabric templates | `https://teams.cloud.microsoft/fabric/{region}/templates/api/teams/{team}/channels...` | `Session` | `crates/chatsvc/src/*` |
| Presence | `regionGtms.presenceUPS` (`https://teams.cloud.microsoft/ups/<region>/v1`) or `https://[<region>.]presence.teams.microsoft.com/v1` | `Session` | `crates/chatsvc/src/presence/*` |
| AMS / AsyncGW | `https://de-prod.asyncgw.teams.microsoft.com/` (`/v1/objects/...`, `/urlp/v1/url/image/original`), `*.asm.skype.com/v1/objects/...` | `Session` | `crates/chatsvc/src/{ams,links,reactions}.rs` |
| Substrate Search | `https://substrate.office.com/search/api/v2/init`, `/search/api/v1/suggestions`, `/searchservice/api/v2/query` | `Session` | `crates/chatsvc/src/substrate_search/mod.rs` |
| Static CDN | `https://statics.teams.cdn.office.net/...` | `Session` | `crates/chatsvc/src/teams_cdn.rs` |
| Personal Teams Free | `https://teams.live.com/api/{chatsvc/consumer/v1,csa/api/v3,mt/beta}/...`, `https://presence.teams.live.com/v1/presence/getpresence/` | `Session` (`PageFetch`) | `crates/chatsvc/src/personal/*` |
| Microsoft Graph | `https://graph.microsoft.com/v1.0/{me,users,teams,chats,drives,sites,shares,me/calendar/getSchedule,me/mailboxSettings}` | `Graph` -> `Session` | `crates/graph/src/{client,urls}.rs` |
| External Calendars (optional) | CalDAV (user-configured HTTPS); Google Calendar (`https://www.googleapis.com/calendar/v3` + loopback OAuth) | Standalone `reqwest` (`rustls`) | `crates/chatsvc/src/{caldav,google_calendar}/*` |

---

## 4. Realtime & WebSocket Surfaces

| Surface | Endpoint | Transport | Source |
|---|---|---|---|
| Trouter (Work & Personal) | `wss://{host}/v4/c?tc=...&timeout=40&epid={epid}&...` (`*.trouter.teams.microsoft.com`, defaults `go-eu.trouter.teams.microsoft.com`, `go.trouter.teams.microsoft.com`) | `NativeTrouter` (`tokio-tungstenite` + `rustls`) or fallback in-page `trouter.js` | `crates/chatsvc/src/realtime/{host,native,runner}.rs` |
| Trouter Registrar | Work: `https://teams.cloud.microsoft/registrar/prod/V2/registrations`; Personal: `https://teams.microsoft.com/registrar/prod/V2/registrations` | `Session::send` (`ic3_scope`) | `crates/chatsvc/src/realtime/host.rs` |
| M365 Copilot ChatHub | `https://substrate.office.com/m365Copilot/Chathub/{user}@{tenant}` (SignalR WebSocket) | In-page `WebSocket` (`fetch.js` `exchange()`) | `crates/chatsvc/src/copilot.rs` |
| AugLoop Compose Copilot | `wss://augloop.office.com/` | In-page `WebSocket` (`fetch.js` `converse()`) | `crates/chatsvc/src/compose_copilot.rs` |

---

## 5. Calling & Media Surfaces (Gated in M4)

| Surface | Endpoint / Mechanism | Source |
|---|---|---|
| Calling Signaling | `https://api-emea.flightproxy.teams.microsoft.com/api/v2/epconv`, `https://api.flightproxy.teams.microsoft.com/api/v2/ep/{host}{path}` | `crates/calling/src/signaling.rs` |
| TURN / Relay | `https://teams.microsoft.com/trap/tokens`; `gateway-{world,in,eu,us}.az.relay.teams.cloud.microsoft`, `worldaz.tr.teams.microsoft.com` (UDP 3478, TCP/TLS 443) | `crates/calling/src/relay.rs` |
| Meeting Options & Whiteboard | `https://teams.{microsoft,cloud.microsoft}.com/api/mt/{region}/beta/meetings/...`, `whiteboard.microsoft.com` | `crates/calling/src/{meeting_options,whiteboard}.rs` |
| Media Stack | `libwebrtc` / `webrtc-sys`, `cpal`, `deep_filter`, `nokhwa`, `ort` / `tract-onnx`, `wgpu` | `crates/calling/Cargo.toml`, `crates/calling/src/call/mod.rs` |

---

## 6. Current Browser / WebView Bridge

- **Linux / macOS (`crates/browser`):** Spawns external Chromium (CDP over `ws://127.0.0.1:9222`) or Firefox (WebDriver BiDi translated to CDP subset in `BidiTransport`). Uses `com.microsoft.identity.broker1` D-Bus on Linux for PRT SSO cookie injection.
- **Windows (`crates/webview`):** Spawns Win32 STA thread hosting Edge WebView2 (`ICoreWebView2`), bridges `TabChannel` to `CallDevToolsProtocolMethod`, parks idle tabs at `/robots.txt` after 60s, and sleeps controllers after 180s.
- **TeamsLite B1 target:** Replace external browser / WebView2 dependency with out-of-process, sandboxed `teamslite-runtime` + `teamslite-runtime-host` behind a `SessionBrowserRuntime` trait, keeping legacy `browser` / `webview` behind a temporary fallback flag until Gate G2.
