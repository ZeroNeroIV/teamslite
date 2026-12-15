# TeamsLite Benchmarks & Performance Budgets (T0.5)

---

## 1. Release Budgets (Gates G3 / G5 / G6)

| Metric | Target | Stretch | Measurement Condition |
|---|---|---|---|
| **Idle RSS** | <= 250 MB | <= 150 MB | 1 org signed in, 5 chats open, idle 15 min |
| **Cold start to chat list visible** | <= 2.5 s | — | Reference-class machine, warm OS disk cache, cached session |
| **2h / 8h Soak RSS drift** | No unbounded growth | < +15 MB over 8h | Signed in, Trouter connected, periodic send/receive |
| **Chat open / 5k-msg scroll** | Smooth 60 fps | — | No frame drops > 32 ms during scroll |
| **External browser dependency** | 0 (none) | — | No bundled Electron, Chrome, Firefox, or WebView2 required after G2 |

---

## 2. Measurement Methodology

- **Linux:** `/usr/bin/time -v` for peak RSS & startup, `/proc/<pid>/smaps_rollup` for private/shared RSS, `scripts/headless-shot.sh` + timestamps for first-paint chat list.
- **Windows:** Windows Performance Counters (`WorkingSetPrivate` / `PrivateBytes`), `Measure-Command` / ETW startup markers, `scripts/window-shot.ps1` (`PrintWindow` flag `2` for DirectX 11).
- **Microbenchmarks:** `criterion` benchmarks for HTML/CSS/IPC parsing, SQLite queries, and message span rendering.

---

## 3. M0 Baseline Measurements (Windows x64)

Measured on Windows x64 (`rustc 1.98.1`, `cargo 1.98.1`, upstream commit `7210e57d`):

| Check | Result | Elapsed | Notes |
|---|---|---|---|
| `cargo check --workspace` | **Pass** (`EXIT=0`) | 11m 38s (698.98 s) | Cold dependency download + check; `app` emitted 17 compiler warnings (requires cleanup for `clippy -D warnings` in WS1). |
| `cargo test -p teams-core -p session -p store -p chatsvc -p graph -p browser` | **Pass** (`EXIT=0`) | 4m 28s (267.55 s) | **1,992 passed, 0 failed, 1 ignored** (`browser/tests/live_chrome.rs` requires live Chrome on port 9444). |
| `cargo test -p app layout_guard` | **Pass** (`EXIT=0`) | 14m 53s (892.81 s) | **117 passed, 0 failed** (551 filtered out; includes first-time build). |
| `cargo test -p app-base -p app-state -p app-call-model -p app-ui-kit -p agents -p mcp -p webview` | **Pass** (`EXIT=0`) | 11m 10s (669.26 s) | **1,795 passed, 0 failed, 0 ignored**. |
| `cargo build -p app` | **Pass** (`EXIT=0`) | 6m 31s (391.43 s) | Debug binary `target/debug/teams.exe` built cleanly. |
| `teams.exe --demo` (debug, 5s post-launch) | **Pass** (running) | — | PID `19708`, `183.9 MB` working set / `66.8 MB` private memory. |

### Pending Baselines (to be captured in WS1 / CI)
- **Linux baseline build, `layout_guard`, and `--demo` RSS/cold-start:** Pending Linux CI runner / VM setup in T1.1.
- **Windows release `.exe` (`cargo build -p app --release`) + `--demo` RSS/cold-start:** Pending `tools/onnxruntime-dll` (`CALLING_ONNXRUNTIME_DLL`) and `gpui-pre-windows` patch staging from `.github/actions/setup-windows/action.yml` in T1.1/T1.5.
