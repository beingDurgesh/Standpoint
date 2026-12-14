# Changelog

## 0.0.4 — 2026-12-14

- **OBS1** [Fixture/test] Compact observations prioritize actionable targets, deduplicate overlapping visual marks, report omissions, and attach a PNG on request or when there is no actionable target. Mark OCR supplies labels and typed unavailability reasons. The calculator regression verifies keypad recall across the initial and successor observations with a budget of 1,500 o200k tokens per observation (#8, #9, #14).
- **OCR1** [Fixture/test] OCR resolves installed Tesseract languages and keeps English as a fallback in default mixed-language selection. Invalid requests and unavailable OCR report `ocr_invalid_lang` and `ocr_unavailable` respectively. Bootstrap reports the dependency result (#9).
- **AX1** [Fixture/test] The first Program observation waits for owned AT-SPI registration, a matching window and editable focus. Timeout preserves independently verified targets. The private cold-open gedit run found a focused editable in 30/30 first observations (`0db15da`, #14, #11).
- **PTR1** [Fixture/test] Raster click proof samples the pointer after motion and before button delivery so compact canvas paint under it can settle. The private canvas fixture went from 0/4 to 4/4 settled dots (`89e7b9b`). No-paint and software-cursor changes remain unproved. Browser document replacement during hover refuses before button dispatch (#10).
- **FENCE1** [Fixture/test] A delivered `UNPROVED` action can return fresh context when native authority is retained. Unknown delivery and custody loss keep input fenced. Program observations omit semantic clicks the native lane would refuse, and gedit reports a visual-only limitation when the editable is unavailable (#10, #11).
- **TEST1 + FLK1** [Fixture/test] Bound clone-fixture waits and synchronize profile-store replacement and truncation at the read boundary (`42dbbf8`). The lab records 50/50 passing repetitions under 12-worker CPU load. The private D-Bus test reports missing prerequisites explicitly (#12).
- **HYG2** [Fixture/test / Static] Report a retained smoke log after checking it exists, and explain an early failure with no log. Consolidated MCP proposal schemas preserve field-specific mixed-form refusals and reduced the framed `tools/list` reply from 3,711 to 3,690 o200k tokens (`c8cc995`). The install docs specify prebuilt Linux `aarch64` assets and the `x86_64` source bootstrap (#2, #3, #6).
- **CI2** [Fixture/test / Static] Browser discovery reports typed candidate rejection reasons. CI preserves redacted smoke diagnostics as an artifact when the smoke run fails. Packaged Chrome discovery on `x86_64` remains under investigation.
- **LP1** [Fixture/test] Admit the audited GNOME Terminal and LibreOffice launcher chains by binding the wrapper, interpreter, companion and window-owner images. Private application tests cover terminal output, Writer readback and MCP cleanup.
- **TAB1** [Fixture/test] Owned Chrome sessions expose tab inventory and support opening, switching and closing owned tabs with fresh observation context. The regression suite checks tab ownership and detach races.
- **MVC1 + MVC2** [Fixture/test] A prepared VM can expose a headless `standpoint-line/v1` serial text channel through MCP. The operator supplies a compatible QEMU or Firecracker executable and guest assets. Tests cover typed input, completion, replay, refusals and teardown. Full installed guest qualification remains open.

## 0.0.3 — 2026-12-14

- Fixed the session resource leak and unexplained `HOLD` replies reported against 0.0.2. Closing a session releases observation claims and private displays and preserves verification of prior proposals. The lab exercised 30 Browser and gedit open-and-close cycles in one MCP server with stable file descriptor and claim counts and no displays left after each close. Every `HOLD` reply carries a reason and a next action.
- Preserved native AT-SPI text-insertion proof when horizontal editor scrolling changes the editable bounds. Regression fixtures check the exact buffer and caret changes, the visible insertion endpoint and the focused receiver.
- Made `standpoint_capabilities` compact by default and kept the full tool map available with `detail: true`. `tools/list` shares schema definitions. The source CLI benchmark recorded `tools/list` falling from 10,010 to 3,711 o200k tokens and default `standpoint_capabilities` from 10,961 to 265. The combined exchange, including `initialize`, fell from 21,025 to 4,030 tokens.
- Added a GitHub-hosted runner step that enables unprivileged user namespaces for Bubblewrap. The installed smoke runner now probes private user and network namespaces before checkout or build, and retains `smoke.log` with diagnostics when the probe fails.
- Standardized public evidence labels in English. Every task-free control non-success reply includes `error_detail` with the stage, reason and next action, including replayed replies. Uncertain delivery includes the native reason when available.
- Fixed the dependency advisories recorded for 0.0.2. The lockfile uses `serde_json` 1.0.157 for RUSTSEC-2026-0649 and RUSTSEC-2026-0650 and pins `serde`, `serde_core` and `serde_derive` to 1.0.228.

## 0.0.2 — 2026-12-14

- Added the agentic MCP facade backed by one tool map. It accepts minimal actions with opaque context, returns field-specific diagnostics, uses English risk values and supports one call per action step with a compact observation and successor context when available.
- Added the visual input lane for owned Program and Browser sessions. It supports `click_at`, `type_visible`, `key_visible`, scroll, drag, double-click, right-click, private clipboard copy and paste, and Unicode text. Visual settlement checks pixel-region changes and uses independent edit or clipboard readback where applicable.
- Added frame-scoped visual marks and OCR labels. The lab reported mark recall of 100/107, mark precision of 100/111, exact OCR on 78/96 labels and median mark extraction of about 5 ms. Extraction timing covers mark detection.
- Added prepared VM discovery, supervised launch, observation, `guest_click`, verification and teardown through the main MCP transport. The saved-console endpoint interface remains available.
- Added one-command `install.sh bootstrap` for a pinned revision and private prefix. It verifies MCP `serverInfo.buildRevision` and tool discovery, checks a saved gedit document and cleanup, and records a `standpoint.bootstrap-receipt/v1`.
- Hardened private Chrome clones with owner-checked orphan recovery and added release and run artifact secret scanning. The smoke includes explicit close, EOF and SIGKILL cleanup checks.
- Added deterministic regression coverage by reserving private Xvfb displays across test processes and synchronizing modal settlement. Added installed smoke checks for tool-map parity, native gesture inventory, canvas grounding, Chrome field and gedit save readbacks, and guest input when approved VM assets are supplied.

## 0.0.1 — 2026-12-14

- Removed the vendored donor tree and legacy bundle packaging. The Linux native release and wheel use a locked Rust workspace. The optional command planner uses a provider-neutral interface.
- Added task-free MCP discovery, session lifecycle, observation, proposals and verification. Installed Program evidence covers typing into an owned gedit window. Program click targets are bound to native frame grants.
- Added owned Chrome sessions with fresh and private-clone profiles. Installed evidence covers observation and field input on fixtures. Subsequent changes exercised navigation, popup capture and clone access.
- Added prepared VM registration and supervised lifecycle code alongside the saved VNC and SPICE console interface. Installed VM guest input qualification remains open.
- Added the offline installed smoke harness, GitHub workflow, contribution templates and private vulnerability reporting instructions.
