# TeamsLite Test & Platform Matrix (T0.6)

---

## 1. Platform Support Matrix

| Tier | OS / Distro | Packaging Targets | Required Gates |
|---|---|---|---|
| **Tier 1** | Ubuntu 22.04 / 24.04 (X11 + Wayland) | `.deb`, `.AppImage`, `.flatpak`, `.tar.gz` | Install + Smoke + E2E + Soak + Perf |
| **Tier 1** | Debian Stable | `.deb`, `.AppImage`, `.tar.gz` | Install + Smoke + E2E |
| **Tier 1** | Fedora latest | `.rpm`, `.flatpak`, `.tar.gz` | Install + Smoke + E2E |
| **Tier 1** | Arch Linux | `.pkg.tar.zst` (AUR/pacman), `.AppImage`, `.tar.gz` | Install + Smoke + E2E |
| **Tier 1** | Windows 10 21H2+ / 11 x64 | MSIX or NSIS/WiX + portable `.zip` + `.exe` | Install + Smoke + E2E + Soak + Perf + DPI |
| **Tier 2** | Linux Mint, Pop!_OS | `.deb`, `.AppImage`, `.flatpak` | Best-effort Smoke |
| **Tier 2** | openSUSE Leap / Tumbleweed | `.rpm`, `.AppImage` | Best-effort Smoke |
| **Tier 2** | NixOS | `flake.nix` (`nix build`) | Best-effort Smoke |

---

## 2. Crate-to-Test Coverage Matrix

| Crate | Unit / Component | Integration / Contract | Property / Fuzz | UI / E2E / Perf |
|---|---|---|---|---|
| `teams-core` (`crates/core`) | `#[cfg(test)]` (61 files) | `tests/engine/main.rs` + 8 suites | Concurrency/race tests | Cold start / sync bench |
| `session` (`crates/session`) | Token/scope/trusted_url | `tests/{events,mock_browser,wake}.rs` | URL/token redaction `proptest` | Auth E2E (mock + live) |
| `runtime` (`crates/runtime`, WS2) | HTML/CSS/DOM/JS bindings | `runtime-host` IPC contract | `proptest` + `cargo-fuzz` (HTML/CSS/URL/JS/IPC) | Runtime RSS & startup bench |
| `runtime-host` (`crates/runtime-host`, WS2) | Allowlist & policy broker | `SessionBrowserRuntime` contract | IPC deserializer fuzz | Sandbox escape & crash-restart |
| `chatsvc` (`crates/chatsvc`) | `#[cfg(test)]` (90 files) | `tests/{drafts,internal_endpoints,messages,pins,realtime}.rs` | Payload/WS parser `proptest` | 1000-event burst stress |
| `graph` (`crates/graph`) | `#[cfg(test)]` (12 files) | `tests/models.rs` | — | File upload/download integration |
| `store` (`crates/store`) | `#[cfg(test)]` (11 files) | `tests/{agents,outbox_drafts,store}.rs` | DB corruption/migration recovery | Query perf & sign-out wipe |
| `platform` (`crates/platform`, WS1) | Keyring/paths/notify/tray/sandbox mocks | OS keyring & sandbox tests | Path/ACL invariants | Tier 1/2 OS matrix |
| `calling` (`crates/calling`) | `#[cfg(test)]` (83 files) | `tests/{key_frame_lifecycle,sdp_golden,video_loopback,video_offer}.rs` | — | M4 10-min call E2E (gated) |
| `app`, `app-base`, `app-state`, `app-ui-kit`, `app-call-model` | `#[cfg(test)]` (316+ files) | `mermaid_child.rs` | `ui_locale`, `theme` WCAG | `layout_guard` (117), `headless-shot.sh`, `window-shot.ps1`, 8h soak |

---

## 3. Environment Matrix

| Environment | Purpose |
|---|---|
| GitHub Actions `ubuntu-22.04` / `ubuntu-latest` + `linux-matrix.yml` (`ubuntu:24.04`, `debian:stable`, `fedora:latest`, `archlinux:latest` containers) | PR fmt/clippy/nextest/audit/deny, Linux packaging & lint, Tier 1 distro runtime tests |
| GitHub Actions `windows-latest` (`windows-11-arm` for build) | PR unit/integration/build, Windows packaging |
| Local/VM Ubuntu 24.04 (Wayland + X11), Fedora, Debian, Arch | Tier 1 install, smoke, E2E, perf, 8h+ soak |
| Local/VM Windows 11 & Windows 10 21H2+ | Tier 1 install, smoke, E2E, perf, DPI, 8h+ soak |
| Tier 2 VMs (Mint, Pop!_OS, openSUSE, NixOS) | Pre-RC best-effort smoke |
