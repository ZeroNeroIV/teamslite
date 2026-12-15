# TeamsLite UI Parity Checklist (T0.1)

**Reference baseline:** `danieldaeschle/rusty-teams` (`7210e57d`, GPUI `gpui-kit = "=0.7.1"`).  
**Rule:** No UI redesign. Preserve Rusty Teams GPUI views, layout, components, shortcuts, themes, density, zoom, and behavior. Backend changes (including `teamslite-runtime` replacing external browser auth) must wire behind existing UI flows. Any unavoidable deviation must be recorded here with reason and before/after screenshots.

---

## 1. Shell, Window Chrome, Startup & Status

| Area | Upstream Crate / Module | Key Symbols | Parity Criteria | Status |
|---|---|---|---|---|
| Main shell & startup | `crates/app/src/views/shell.rs` | `AppShell`, `OpenTarget`, `Startup`, `UserInputHandle`, `chat_list_resize.rs`, `team_keys.rs` | Window layout, pane resizing, keyboard focus, startup routing | Baseline |
| Title bar & chrome | `crates/app/src/views/title_bar.rs` | `window_options`, `render_title_bar`, `mode_label`, `update_button`, `TITLE_BAR_HEIGHT` | Custom title bar, mode badge (`--demo`), update button | Baseline |
| Splash & startup phases | `crates/app/src/views/splash.rs` | `Splash`, `Phase`, `StartupFacts` | Cold-start splash transitions to chat list | Baseline |
| Cold-start email prompt | `crates/app/src/views/cold_start_email.rs` | `ColdStartEmailPrompt` | ADR 0031 email prompt before sign-in | Baseline |
| Primary navigation rail | `crates/app/src/views/rail.rs` | `RailView`, `RailBadge` | Activity, Chats, Teams/Channels, Calendar, Calls, Agents tabs + unread badges | Baseline |
| Status & account menu | `crates/app/src/views/status_menu.rs` | `own_status_button`, `settings_more_button` | Presence picker, status message, org/account switcher, sign-out | Baseline |
| Connection banner & toasts | `crates/app/src/views/connection_banner.rs`, `notice_toast.rs`, `crates/app-state/src/connection_banner.rs` | `render_connection_banner`, `NoticeToasts` | Offline/reconnecting banner and transient notice toasts | Baseline |

---

## 2. Sidebar, Activity, Quick Views, Teams, Calendar & Calls Pages

| Area | Upstream Crate / Module | Key Symbols | Parity Criteria | Status |
|---|---|---|---|---|
| Chat & channel sidebar | `crates/app/src/views/sidebar.rs`, `sidebar/chat_filter_bar.rs`, `sidebar/channel_filter_bar.rs`, `crates/app-state/src/sidebar_model.rs` | `SidebarView`, `SidebarTab`, `SidebarEvent` | Chat list, pinned chats, folders, unread/mentions filter, search filter | Baseline |
| Activity feed | `crates/app/src/views/activity_panel.rs`, `crates/app-state/src/activity/*` | `ActivityPanel`, `ActivityPanelEvent` | Activity items, filter, jump-to-message | Baseline |
| Quick views | `crates/app/src/views/quick_view_pane.rs` | `QuickViewPane`, `QuickViewEvent`, `QuickRow`, `QuickView::{Mentions, Drafts, Saved}` | Mentions, Drafts, Saved panes | Baseline |
| Team management | `crates/app/src/views/manage_team_page.rs` | `ManageTeamPage` | Team/channel members, settings, management | Baseline |
| Calendar | `crates/app/src/views/calendar_view.rs`, `calendar_month.rs`, `calendar_mini_month.rs`, `calendar_picker.rs`, `calendar_date_picker.rs`, `calendar_event_dialog.rs` | `CalendarView`, `DatePicker`, `EventPeek`, `EventPeekEvent` | Day/week/month views, mini month, event peek, RSVP, meeting join | Baseline |
| Calls page | `crates/app/src/views/calls_page.rs` | `CallsPage` | Dial pad, speed dial, call history | Baseline |
| Agents panel | `crates/app/src/agents/agents_panel.rs`, `run_chip.rs` | `AgentsPanel` | Agent runs and status chips | Baseline |

---

## 3. Conversation / Thread View & Message Rendering

| Area | Upstream Crate / Module | Key Symbols | Parity Criteria | Status |
|---|---|---|---|---|
| Conversation container | `crates/app/src/views/conversation.rs` + submodules (`header.rs`, `chat_header_actions.rs`, `channel_details.rs`, `feed.rs`, `paging.rs`, `jump.rs`, `open.rs`, `send.rs`, `reactions.rs`, `deletes.rs`, `pins.rs`, `proposal.rs`, `recap.rs`, `scheduled.rs`, `forward_select.rs`, `detached.rs`, `absence.rs`, `appear_tracker.rs`, `copilot.rs`, `notes_space.rs`, `receipt_fade.rs`, `render_env.rs`, `shared.rs`) | `ConversationView`, `hosted_conversation`, `MessageScroll` | Header actions, infinite scroll/paging, jump-to-message, read receipts, Copilot/notes/recap/shared tabs | Baseline |
| Pop-out chat window | `crates/app/src/views/chat_pop_out.rs` | `ChatPopOutView` | Detached chat window parity | Baseline |
| Message rows & actions | `crates/app/src/views/message_row.rs`, `message_actions.rs`, `message_context_menu.rs`, `message_appear.rs`, `post_card.rs`, `pin_banner.rs`, `announcement_banner.rs`, `call_card.rs`, `link_preview.rs`, `translation_line.rs`, `jumbo_emoji.rs`, `scheduled_toolbar.rs`, `toolbar_placement.rs` | `render_message_row`, `render_skeleton_row`, `MessageMenu`, `ReactionAdder`, `OpenContextMenu`, `PostActions`, `PinBannerData` | Hover toolbar, context menu, reactions, reply, edit, delete/undo, pin, forward, translation, link previews | Baseline |
| Find, Shared & Recap tabs | `crates/app/src/views/find_panel.rs`, `shared_tab.rs`, `recap_tab.rs` | `FindPanel`, `LibraryView`, `MessagesView`, `RecapView` | In-chat search, shared files/links, meeting recap | Baseline |
| Adaptive Cards | `crates/app/src/views/adaptive_card.rs`, `card_carousel.rs`, `card_code_block.rs`, `card_icon.rs`, `card_input.rs`, `card_media.rs`, `card_table.rs`, `card_widgets.rs`, `crates/app-ui-kit/src/card_chart.rs` | `card_view`, `cards_view` | Card rendering, inputs, actions, task dialogs (`dialog_overlay.rs::render_task_dialog`) | Baseline |
| Rich text & UI kit | `crates/app-ui-kit/src/render/*`, `channel_tabs.rs`, `draft_style.rs`, `reaction_proposal_pill.rs`, `scroll_edge.rs`, `settings_controls.rs`, `spinner.rs`, `widgets.rs`, `long_press.rs` | `FlowText`, `SelectableRichText`, `Pill`, `Participant`, `LinkContextMenu`, `LinkTooltip`, `ChannelPane` | Text selection, syntax highlighting, mentions/pills, link tooltips | Baseline |

---

## 4. Composer, Formatting, Attachments & Pickers

| Area | Upstream Crate / Module | Key Symbols | Parity Criteria | Status |
|---|---|---|---|---|
| Composer & popups | `crates/app/src/views/composer.rs` + `composer/*` (`render.rs`, `toolbar.rs`, `mentions.rs`, `slash.rs`, `format_menus.rs`, `table.rs`, `attach_menu.rs`, `cloud_picker.rs`, `plus_menu.rs`, `delivery.rs`, `schedule.rs`, `post.rs`, `drafts.rs`, `history.rs`, `code_language.rs`, `rewrite.rs`, `rule.rs`, `upload.rs`) | `Composer`, `ComposerEvent`, `Outgoing`, `SlashPopup`, `FormatPopup`, `TablePicker`, `CloudPicker`, `PlusAction` | Rich formatting, markdown shortcuts, `@mentions`, `/commands`, tables, scheduled send, delivery options, drafts | Baseline |
| Format toolbar | `crates/app/src/views/format_toolbar.rs` | `FormatButton`, `BarFit`, `ButtonState`, `Placement`, `Mode` | Toggleable formatting bar | Baseline |
| Attachments & tray | `crates/app/src/views/attachment_tray.rs`, `attachments.rs` | `AttachmentTray`, `TrayItem`, `UploadJob`, `ImageActions`, `FileActions` | Drag/drop, clipboard paste, upload progress, inline images/files | Baseline |
| Emoji, GIF, Sticker & Reactions | `crates/app/src/views/emoji_popup.rs`, `fun_picker.rs`, `skin_tone_choices.rs`, `reaction_picker.rs`, `reaction_pills.rs`, `customize_reactions.rs` | `EmojiPopup`, `FunPicker`, `ReactionPicker`, `ReactionPopover`, `open_customize_reactions` | `:shortcode` autocomplete, Emoji/GIF/Sticker tabs, skin tones, custom quick reactions | Baseline |

---

## 5. Settings, Notifications, Tray & Modals

| Area | Upstream Crate / Module | Key Symbols | Parity Criteria | Status |
|---|---|---|---|---|
| Settings dialog | `crates/app/src/settings/mod.rs`, `dialog.rs`, `nav.rs`, `crates/app-state/src/settings_section.rs` | `SettingsDialog`, `NavLayout`, `NavSearch`, `SettingsSection` | `TEAMS_GROUP` (`general`, `notifications`, `appearance`, `regional`, `chats`, `calls`, `calendar`, `caldav_form`, `google_client_form`, `devices`, `account`), `RUSTY_GROUP` (`AgentsSettings`, `McpView`), `help`, `about` | Baseline |
| Notifications & toasts | `crates/app/src/notify/center.rs`, `toast.rs`, `ring_view.rs`, `meeting_view.rs`, `agent_toast.rs`, `desktop_history.rs`, `crates/app-base/src/notify/platform/linux_notifications.rs` | `NotificationCenter`, `ToastView`, `PillView`, `RingView`, `MeetingToastView`, `DesktopNotifications` | In-app toasts, OS notifications (Linux D-Bus + Windows), sounds, DND/quiet hours | Baseline |
| System tray & badge | `crates/app-base/src/notify/platform/{mod.rs,tray_icon_impl.rs,linux_tray.rs,linux_badge.rs,windows_impl.rs}` | `Tray`, `TrayCommand`, `TrayPresence`, `LauncherBadge` | Presence icon, unread badge, tray menu actions | Baseline |
| Modals & media viewers | `switcher.rs`, `new_chat.rs`, `forward_dialog.rs`, `profile_card.rs`, `status_message_dialog.rs`, `shortcuts_dialog.rs`, `add_people_dialog.rs`, `channel_admin_dialogs.rs`, `create_channel_dialog.rs`, `join_dialog.rs`, `new_meeting_dialog.rs`, `section_dialog.rs`, `group_name.rs`, `group_picture.rs`, `chat_members.rs`, `chat_menu.rs`, `rsvp_menu.rs`, `lightbox.rs`, `image_viewer.rs`, `video_viewer.rs`, `text_viewer.rs`, `video_player/`, `inline_video.rs` | `Switcher`, `NewChatDraft`, `ForwardDialog`, `ProfileCard`, `ShortcutsDialog`, `Lightbox`, `ImageViewer`, `VideoViewer`, `TextViewer` | Quick switcher (`Ctrl+K`/`Ctrl+E`), new chat, forward, profile card, media viewers | Baseline |

---

## 6. Call UI (Gated in M4)

| Area | Upstream Crate / Module | Key Symbols | Parity Criteria | Status |
|---|---|---|---|---|
| Call windows & stage | `crates/app/src/call/overlay.rs`, `views/call_window.rs`, `prejoin_view.rs`, `call_view.rs`, `call_stage.rs`, `call_layouts.rs`, `call_controls.rs`, `call_control_fold.rs`, `call_toolbar.rs`, `call_view_menu.rs`, `call_extras.rs`, `call_mic_meter.rs`, `call_health.rs`, `call_notice.rs`, `call_organizer.rs`, `call_people.rs`, `call_record.rs`, `call_transcript.rs`, `call_end_view.rs`, `call_mini_window.rs`, `call_pop_out.rs`, `call_share_gallery.rs`, `share_bar.rs`, `transfer_picker.rs` | `CallWindows`, `CallWindowView`, `PrejoinView`, `StageMode`, `MiniWindowView`, `ShareBarView`, `ShareBorderView`, `ShareGalleryView`, `SharePopOutView`, `TranscriptPanel` | Prejoin audio/video/background, active call stage, screen-share bar/border/gallery, mini-window, transcript, call health | Baseline |
| Call state model | `crates/app-call-model/src/model.rs`, `crates/app-state/src/call/mod.rs` | `ActiveCall`, `CallModel`, `CallLayout`, `StageLayout`, `BackgroundLibrary` | Pure state parity | Baseline |

---

## 7. Shortcuts, Themes, Density, Zoom & Localization

| Feature | Upstream Location | Details | Parity Criteria |
|---|---|---|---|
| Keyboard shortcuts | `crates/app/src/views/actions.rs`, `shortcuts.rs`, `shell.rs`, `composer.rs` | 4 groups (`General`, `Navigation`, `Composer`, `Calls`), 5 scopes | All `SHORTCUTS` and `ALTERNATE_KEYS` resolve identically |
| Themes & contrast | `crates/app-base/src/theme/schemes.rs`, `theme.rs`, `appearance.rs`, `crates/app/src/active_appearance.rs` | `RUSTY_TEAMS` (default) & `TEAMS` schemes; `Dark`, `Light`, `HighContrast`, `FollowOperatingSystem`; `GoogleSansFlex` + Linux `NotoColorEmoji` | WCAG contrast tests + OS theme/high-contrast tracking |
| Message density | `crates/app/src/settings/chats.rs`, `sidebar.rs`, `message_row.rs`, `crates/app-ui-kit/src/layout.rs` | `Comfy` (54 px chat row, 1060 px runway) vs `Compact` (32 px chat row) | Exact spacing and row heights |
| Window zoom | `crates/app-base/src/zoom.rs`, `appearance.rs`, `crates/app/src/views/window_zoom.rs` | 14 `ZOOM_STEPS` (`0.5`–`4.0`, default `1.0`), `Ctrl+=`/`-`/`0` | Pointer/scroll/drop unzoomed accurately |
| Localization | `crates/app-base/locales/*.yml`, `crates/app-base/src/ui_locale.rs`, `crates/app/src/active_locale.rs` | 8 locales (`en`, `de`, `es`, `fr`, `it`, `nl`, `pl`, `pt-BR`), `Auto` OS matching + live switch | Every `tr(...)` key present and placeholder-aligned |

---

## 8. Parity Verification & Deviation Log

- **Automated checks:** `cargo test -p app layout_guard` (117 tests covering static negative-offset/hover/divider rules + headless `#[gpui_kit::test]` frames at `640x480`, `1280x800`, `1920x1080`), `shortcuts` keymap tests, `ui_locale` catalog tests, `theme` WCAG contrast tests.
- **Visual checks:** Linux `scripts/headless-shot.sh` / `scripts/layout-sweep.sh`; Windows `scripts/window-shot.ps1` (`PrintWindow` flag `2` for DX11).
- **Deviations:** *None yet (M0 baseline).*
