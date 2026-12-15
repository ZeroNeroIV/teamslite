# TeamsLite Test Plan (T0.6)

Continuous testing from M1 onward, with full non-functional, platform-matrix, and release-candidate verification in M6 (Gate G6).

---

## 1. Test Principles

- **Test pyramid:** Majority fast unit and property tests; targeted integration/contract tests with mock Teams/IdP servers; focused E2E and smoke tests.
- **Deterministic CI:** No live Microsoft credentials in PR CI. Use sanitized `fixtures/` and mock servers (`crates/browser/tests/mock_server.rs`, `crates/session/tests/mock_browser.rs`, `crates/core/tests/engine/common.rs`). Live E2E runs are opt-in and isolated.
- **Every bug gets a regression test:** No P0/P1/P2 fix merges without an automated regression test/fixture.
- **Zero secrets in fixtures/logs:** Automated secret-scan and redaction checks run on every PR.

---

## 2. Existing Upstream Test Baseline

Observed in `danieldaeschle/rusty-teams` (`7210e57d`):
- **Core / Protocol:** `teams-core` (`tests/engine/main.rs` 10-submodule suite + 8 integration files + 61 `#[cfg(test)]` files), `chatsvc` (5 integration files + 90 `#[cfg(test)]`), `graph` (`tests/models.rs` + 12 `#[cfg(test)]`), `store` (3 integration files + 11 `#[cfg(test)]`), `session` (3 integration files + 17 `#[cfg(test)]`), `browser` (`tests/mock_server.rs` + `#[ignore]` `live_chrome.rs` + 13 `#[cfg(test)]`), `calling` (4 integration files + 83 `#[cfg(test)]`), `agents` (2 integration files + 11 `#[cfg(test)]`), `mcp` (`tests/http.rs` + 7 `#[cfg(test)]`).
- **UI / App:** `app` (`layout_guard.rs` 117 tests, `composer/tests.rs` 111 tests, `shortcuts.rs` 11 tests, `tests/mermaid_child.rs`, 97 `#[cfg(test)]`), `app-base` (65 `#[cfg(test)]`, including `ui_locale` and `theme` WCAG contrast), `app-state` (106 `#[cfg(test)]`), `app-call-model` (37 `#[cfg(test)]`), `app-ui-kit` (11 `#[cfg(test)]`).
- **Scripts / Packaging:** `scripts/{headless-shot,layout-sweep,smoke-linux}.sh`, `scripts/{window-shot,smoke-windows,soak-windows,package-windows,build-windows-native}.ps1`, `scripts/{call-e2e,call-echo-e2e,live-matrix}.mjs`, `packaging/linux/{apprun-test,verified-download-test}.sh`, `.github/scripts/test_*.py`.
- **Property-based & IPC/Auth E2E suites:** `crates/runtime-host/tests/security_props.rs` (4 `proptest`s), `crates/runtime/tests/{ipc_e2e,auth_flow,runtime_props}.rs`.
- **Gaps to close in WS1–WS6:** Add `cargo-fuzz` + ASAN targets for `teamslite-runtime`, Windows MSIX/NSIS installer tests, and 8–24h soak/leak harnesses.

---

## 3. Test Types & Owners

| Test Type | Tooling / Approach | Owner | Cadence |
|---|---|---|---|
| **Unit & Component** | `cargo nextest` / `cargo test` per crate | Crate owners | Every PR |
| **Property-based** | `proptest` (URL/origin allowlist, HTML/CSS/IPC parsers, redaction, cookie isolation) | Runtime / Security | PR (quick) + Nightly |
| **Fuzzing** | `cargo-fuzz` + ASAN/UBSAN (HTML/CSS/URL parsers, JS bindings, IPC deserializer) | Security / Runtime | Nightly + M6 budget |
| **Static Analysis & Supply Chain** | `cargo fmt --check`, `cargo clippy -D warnings`, `forbid(unsafe_code)`, `cargo audit`, `cargo deny`, secret scan | Platform / Security | Every PR |
| **Contract & Integration** | Mock Teams/IdP servers, `SessionBrowserRuntime` contract suite, `runtime-host` <-> `runtime` IPC | Core / Runtime | Every PR / Nightly |
| **UI & Snapshot** | `layout_guard`, `shortcuts`, `ui_locale`, `theme`, `headless-shot.sh` / `window-shot.ps1` | UI / QA | Every PR |
| **Smoke & E2E** | `--demo` launch + sign-in/chat/send/react/attach/sign-out (mock + opt-in live) | QA | Per PR (smoke) / Nightly (E2E) |
| **Perf, Memory, Load, Stress, Soak** | `criterion`, RSS (`smaps_rollup` / Windows counters), 5k-msg scroll, 8–24h soak | QA / Perf | Nightly (short) / M6 (8–24h) |
| **Resilience / Chaos** | Network drop, 401/429, IPC runtime crash/restart, disk full | Core / Runtime / QA | Nightly / M6 |
| **Security & Pen-test Checklist** | Origin bypass, sandbox escape, redaction in logs/dumps, sign-out wipe | Security | PR / M6 |
| **Install / Upgrade / Compatibility** | Tier 1 & Tier 2 package install, upgrade, DB migration, uninstall | Platform / QA | M5 / M6 |
| **Accessibility, Localization & UAT** | Keyboard nav, focus, WCAG contrast, Windows DPI, 8 locales, exploratory/UAT | UI / QA / ORCH | M6 |

---

## 4. CI Cadence

- **Per PR:** `cargo fmt --check`, `cargo clippy -D warnings`, `cargo audit`, `cargo deny`, `cargo nextest` (unit, component, quick property, mock integration, contract, UI `layout_guard`), Linux + Windows build & `--demo` smoke.
- **Nightly:** Full integration, mock E2E, short `cargo-fuzz` run, `criterion` perf baseline, 1–2h soak, resilience tests.
- **Weekly / Pre-RC (M6):** Full Tier 1/Tier 2 platform matrix, 8–24h soak, stress/load, install/upgrade/uninstall/sign-out wipe, accessibility, exploratory, pen-test checklist, UAT.

---

## 5. M6 Entry / Exit Criteria & Defect Policy

- **M6 Entry:** G5 passed; Tier 1/2 environments & sanitized fixtures ready; all automated suites runnable in CI; zero open P0.
- **G6 Exit (RC Signoff):** 100% Tier 1 smoke & required E2E pass; zero open P0/P1 (P2 require ORCH waiver); 8h+ soak pass on Linux + Windows (no crash, deadlock, or unbounded RSS growth); RSS <= 250 MB and cold start <= 2.5 s met; security gates pass; install/upgrade/uninstall/sign-out wipe pass on all Tier 1 targets; QA + Security + ORCH signoff in `docs/decisions.md`.
- **Severity:** **P0** (crash/data loss/token leak/security bypass — blocks immediately), **P1** (core flow broken — blocks release), **P2** (workaround exists — fix or waiver), **P3** (minor — backlog).
