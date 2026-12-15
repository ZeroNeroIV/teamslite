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
| `scripts/smoke-windows.ps1` (debug `--demo`, 5s) | **Pass** | 5s | `working_set_mb=75.8`, `private_mb=71.9` (<= 250 MB budget). |
| `scripts/soak-windows.ps1` (debug `--demo`, 20s warmup + 15s) | **Finding** | 35s | `WorkingSet` stayed `136–150 MB` (<= 250 MB), but `PrivateMemorySize64` jumped `133.4 -> 238 MB` (`+104.6 MB` > `50 MB` drift threshold) — tracked for WS3/M6 release-build soak profiling. |
| `scripts/package-windows.ps1 -Profile debug` | **Pass** | — | `dist/teamslite-0.9.0-windows-x64-portable.zip`, SHA-256 `f080b3635af7378989d24e115075f784c034efab87354712c82b89f72fa4a97c`. |
| `scripts/build-windows-native.ps1` (release) | **Pass** (`EXIT=0`) | 40m 17s | `onnxruntime.dll` (1m 29s) + `teams.exe` (175.94 MB) + `teamslite-runtime.exe` (3.2 MB) + `teamslite-0.9.0-windows-x64-portable.zip` (78.39 MB, SHA-256 `3e2f11c7580fc0679f0afa37e69756b6889b73a19dc15022ca0399fe86a897e7`). |
| `scripts/smoke-windows.ps1` (release `--demo`, 5s) | **Pass** (`EXIT=0`) | 5s | `working_set_mb=230.8`, `private_mb=264.8` (<= 250 MB budget). |
| `scripts/soak-windows.ps1` (release `--demo`, 20s warmup + 15s) | **Pass** (`EXIT=0`) | 35s | `start_ws_mb=120.1`, `peak_ws_mb=123.6` (under 150 MB stretch!), `start_priv_mb=138.5`, `end_priv_mb=137.7`, `drift_mb=-0.8`. |

### Pending Baselines (to be captured in CI / M6)
- **Linux baseline build, `layout_guard`, and `--demo` RSS/cold-start:** Pending Linux CI runner / VM setup in T1.1.
- **8h+ endurance soak on Linux and Windows:** Scheduled for M6/G6.
