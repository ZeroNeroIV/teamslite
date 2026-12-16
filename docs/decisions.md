# TeamsLite Architecture & Gate Decisions (ORCH)

Note: Upstream `danieldaeschle/rusty-teams` also has historical ADRs in `docs/decisions/`. TeamsLite orchestrator decisions and gate signoffs are tracked here.

---

## ADR-0001: Fork-First Rusty Teams + B1 Native Core & Specialized Runtime

- **Status:** Accepted (M0)
- **Decision:** Fork `danieldaeschle/rusty-teams` (`7210e57d`) preserving full git history. Keep Rusty Teams GPUI UI (`crates/app*`) and native protocol/state crates (`teams-core`, `chatsvc`, `graph`, `store`, `session`). Introduce `teamslite-runtime` + `teamslite-runtime-host` behind a `SessionBrowserRuntime` trait to replace external Chromium/Firefox (`crates/browser`) and Edge WebView2 (`crates/webview`) for captured Microsoft auth/embedded surfaces only. Keep legacy `browser`/`webview` behind a fallback flag until Gate G2.
- **Rationale:** Preserves mature GPUI UI and Teams protocol logic while eliminating external browser dependencies and narrowing web attack surface to an out-of-process, sandboxed, allowlisted micro-engine.

## ADR-0002: Host Environment & Cross-Platform CI Strategy

- **Status:** Accepted (M0)
- **Context:** Local development workstation is Windows x64 (`rustc 1.98.1`, no WSL installed); Tier 1 targets include Ubuntu 22.04/24.04, Debian Stable, Fedora latest, Arch Linux, and Windows 10/11 x64.
- **Decision:** Run Windows native builds/tests locally and use GitHub Actions Linux containers/runners (`ubuntu-22.04`, `debian`, `fedora`, `archlinux`) + `windows-latest` from T1.1 onward so every milestone is verified on both Linux and Windows.
- **Toolchain gap observed in M0:** `cargo-nextest`, `cargo-audit`, and `cargo-deny` are not yet installed in the local Windows toolchain and `.github/workflows/test.yml` does not yet run `fmt`, `clippy`, `audit`, or `deny`. Closing both is part of T1.1.

---

## Gate G0 Checklist (Fork & Discovery)

| Item | Artifact / Evidence | Status |
|---|---|---|
| T0.0 Fork `danieldaeschle/rusty-teams` preserving history (`upstream` remote) | Commit `7210e57d`, `cargo check --workspace` (`EXIT=0`), 1,992 headless tests pass | **Done** |
| T0.1 UI parity checklist | [`docs/ui-parity.md`](ui-parity.md) | **Done** |
| T0.2 Sanitized auth/chat/Graph/realtime/calling surface inventory | [`docs/surface-inventory.md`](surface-inventory.md) | **Done** |
| T0.3 Runtime capability matrix & B1 allowlist/exclusions | [`docs/runtime-matrix.md`](runtime-matrix.md) | **Done** |
| T0.4 Threat model & security release gates | [`docs/threat-model.md`](threat-model.md) | **Done** |
| T0.5 Baseline benchmarks & release budgets | [`docs/benchmarks.md`](benchmarks.md) | **Done** |
| T0.6 Test strategy & platform matrix | [`docs/test-plan.md`](test-plan.md), [`docs/test-matrix.md`](test-matrix.md) | **Done** |
| **G0 Signoff** | Approve B1 origin allowlist/scope, test plan, and GitHub fork remote (`origin`) | **Approved** (Windows baseline: 3,904 tests passed across headless + `layout_guard` + remaining crates; `teams.exe --demo` verified live at 183.9 MB working set / 66.8 MB private memory) |

---

## Gate G1 Checklist (Cross-Platform Foundation — WS1)

| Item | Artifact / Evidence | Status |
|---|---|---|
| T1.1 CI lint & security gates | `deny.toml` + `.github/workflows/test.yml` (`lint-and-security`: `fmt`, `clippy`, `audit`, `deny`) | **Done** (CI run pending GitHub push) |
| T1.2 Cross-platform `platform` crate | `crates/platform` (`#![forbid(unsafe_code)]`: `AppPaths`, `SecretStore`, `SandboxPolicy`, `PlatformCapabilities`) — 6 unit tests pass | **Done** |
| T1.3 Secret-handling audit (`zeroize` + `Debug` redaction) | `HeldToken`, `GoogleTokenSet`/`GoogleAccount`, `GoogleOAuth`/`AuthPending`/`TokenBundle`, `McpEndpoint` zeroized & redacted; tests pass | **Done** |
| T1.4 Complete sign-out wipe | `crates/app/src/sign_out.rs` + `google_oauth_client::delete_secret_blocking` wipes `rusty-teams.google-oauth` & `runtime-profile*` | **Done** |
| T1.5 Baseline flows on Linux + Windows | Windows verified (3,904+ tests & `--demo`); Linux CI verification pending GitHub push | **In Progress (Windows Done / Linux Pending CI)** |

---

## Gate G2 Checklist (Specialized Runtime Engine — WS2)

| Item | Artifact / Evidence | Status |
|---|---|---|
| T2.1 `SessionBrowserRuntime` trait + typed IPC | `crates/runtime-host` (`contract.rs`, `protocol.rs` v1, `MAX_IPC_FRAME_BYTES = 4 MiB`, `RuntimeTransport` -> `session::Transport`) | **Done** |
| T2.2 Out-of-process worker launcher | `crates/runtime-host/src/launcher.rs` + `crates/runtime-sandbox` (Windows Job Object `ActiveProcessLimit=1`/`KILL_ON_JOB_CLOSE`/UI restrictions; Linux `prctl` `NO_NEW_PRIVS`/`PR_SET_DUMPABLE=0`/`RLIMIT_CORE=0` + Landlock ABI v1) | **Done** |
| T2.3 Cookie jar + dual-enforced origin allowlist | `OriginPolicy` in `runtime-host` + `runtime`, `CookieJar` (`HttpOnly`, `Secure`, domain/path, `msal.cache.encryption`, `zeroize`) | **Done** |
| T2.4 HTML/DOM/layout subset | `crates/runtime/src/{dom,layout}.rs` (`html5ever` via `scraper`, auth form & layout boxes) | **Done** |
| T2.5 Minimal JS bindings (`JsEngine`) | `crates/runtime/src/js.rs` (`TeamsJsEngine`: `localStorage`/`sessionStorage`, `document.cookie`, `btoa`/`atob`, redacted `console`) | **Done** |
| T2.6 Out-of-process E2E & secret isolation | `crates/runtime/tests/{ipc_e2e,auth_flow}.rs` (`SubmitForm` POST + hidden-field merge + action origin check) + `TEAMS_USE_RUNTIME=1` flag wired in `crates/app/src/account_session.rs`; fork synced with `upstream/main` (`1433dfaf`, v0.10.0+) | **In Progress (App Flag + Mock/IPC/AuthFlow Done)** |

---

## WS5 / WS6 Progress (Hardening, Packaging & Testing)

| Item | Artifact / Evidence | Status |
|---|---|---|
| Property-based security & parser tests | `crates/runtime-host/tests/security_props.rs` (4 `proptest`s), `crates/runtime/tests/runtime_props.rs` (2 `proptest`s) | **Done** |
| Windows portable packaging & smoke/soak harnesses | `scripts/build-windows-native.ps1` (release build + portable zip SHA-256 `f23589dd5a20c484bcf7b4f8e564ae642d60c74f05517e4c3306e6e342a263be`), `scripts/smoke-windows.ps1` (release 230.8 MB WS), `scripts/soak-windows.ps1` (release peak 123.6 MB WS, -0.8 MB drift) | **Done** |
| Runtime resilience & Tier 1 Linux distro CI matrix | `crates/runtime/tests/resilience.rs` (3 tests: multi-profile isolation, path-traversal rejection, crash/respawn recovery) + `.github/workflows/linux-matrix.yml` (`ubuntu:24.04`, `debian:stable`, `fedora:latest`, `archlinux:latest`) | **Done** (CI run pending GitHub push) |
| Gate G2 browserless OAuth2 runtime | `crates/runtime/src/oauth.rs` (Device Code + Refresh Token + JWT `tid` extraction), `crates/runtime-host/src/transport.rs` (`FETCH_SCRIPT` interception + OS keyring persistence), `crates/app` (`--runtime` flag, zero-browser startup, GPUI banner, sign-out wipe), `crates/runtime/tests/oauth_e2e.rs` | **Done** |
