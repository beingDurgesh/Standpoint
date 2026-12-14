# Changelog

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
