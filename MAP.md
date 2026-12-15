# Standpoint truth map

## Snapshot

Start at `README.md`, then read the relevant promise row below and follow it to the contract.

Source coordinates refer to the current checkout. Read `lab.lock` from the exact product commit to identify its paired lab revision. Match the installed smoke report to that product commit and the lab qualification report to both revisions. Historical runs are recorded in `lab:docs/EVIDENCE.md`. Findings without execution evidence are marked absent. [Release qualification](docs/RUNBOOK.md#release-qualification)

Static evidence is code or documentation inspection. Fixture evidence exercises controlled inputs. Installed evidence checks an installed artifact or entry point. Live evidence observes a running application or guest. A run can be both installed and live and use a disposable fixture.

Use `path::symbol` for code declarations and `path:line` for source lines. Bare Python filenames start at `standpoint/`. References prefixed with `lab:` are in the separate lab checkout. Host lab tests need `STANDPOINT_HOST_SMOKE_PREFIX`. The Profile class also needs `STANDPOINT_PROFILE_TEST`.

## Promises

| Surface · promise | Computation | Evidence class | Limit |
|---|---|---|---|
| **MCP** · `standpoint_` registry | `protocol.py::OperationRegistry._normalize` checks request shape, caller and observation. `control.py::Dispatcher._dispatch` and `coordinator.py::TransportCoordinator._dispatch` replay requests. | Fixture · `test_dynamic_registry_transports_and_alias_share_replay` exercises missing fields and shared raw, MCP and alias replay. | The fixture uses stub handlers. |
| `capabilities` | `coordinator.py::TransportCoordinator._capabilities` lists tools, asynchronous session support and limits. | Installed · `tools/list` advertised the registry at `51412fe`. | Direct `capabilities` evidence is absent from that run. |
| `launch_list` Program | `discovery.py::ProgramInventory.list` filters Programs and binds the cursor to the query. | Fixture · insertion/replay test uses stub `previously_witnessed`. Installed · gedit was listed as `unverified` at `fda5f98`. | Live pagination evidence is absent. |
| `launch_list` Browser | `discovery.py::BrowserInventory.list` selects by name or normalized root, deduplicates images and scopes cursors to transport, kind, query and inventory. Chrome profile metadata is read without launching the source. | Fixture · raw/MCP cursor parity and foreign or stale cursor rejection. Installed · discovery of a generated Chrome profile at `089650b`. | Installed evidence uses a disposable profile. |
| `session_open/list` | `coordinator.py::SessionActor.open` binds the AI lease to the host, display, caller and epochs. Eligible fresh Chrome opens with owned CDP. Private clone selects a profile ID, root and label, or a seed handle. | Installed, live · gedit moved from `LAUNCH_NOT_FOUND` and an empty list to `AGENT` at `fda5f98`. Seed clone at `51412fe`. Fresh Chrome and profile clone at `089650b`. | Generic browser launches can lack owned input. |
| Private display range | `session.py::_reserve_display` validates the inclusive `STANDPOINT_DISPLAY_RANGE`, atomically binds an abstract socket and checks X11 lock and socket paths. Explicit selections bypass the environment. The unset range is `121-32767`. | Fixture · `lab:tests/test_display_range.py` exercises concurrent thread and process reservations, exhaustion, invalid input, explicit selection and the default. | Allocator tests exercise reservations. Installed concurrent Xvfb opens within a configured range are absent. |
| `session_close` / EOF | `coordinator.py::SessionActor.close` and `coordinator.py::TransportCoordinator._shutdown` report unproved removal as `CLEANUP_UNPROVED`. | Installed, live · explicit `CLOSED` and EOF with `owned_objects_absent=true` at `fda5f98`. Clone removal and fresh cleanup retry at `089650b`. | These receipts cover the owned sessions in the cited runs. |
| `standpoint_session_resume` | `coordinator.py::SessionActor.resume` requires `human_return` and known delivery when input is fenced. | Fixture · `test_takeover_cancels_before_dispatch_and_retains_delivery_after_dispatch` checks missing return and matching simulated epochs. | Installed human return evidence is absent. |
| `standpoint_observe` | `observation.py::public_observation` projects image, OCR, structure, targets, inventory hash and input. `coordinator.py::SessionActor.observe` publishes requested descriptions. | Installed, live · gedit AT-SPI readback at `fda5f98`, browser PNG/RGB hashes and CDP targets at `51412fe`, and fresh browser frame hash at `089650b`. | Evidence for requested descriptions is absent. |
| `standpoint_propose` Program type and save | `program.py::_execute_edit` binds a focused editable. `src/authority.rs::Visual::execute_visual` rechecks before XTEST. `src/atspi.rs::Editable::proves_insert` compares text, caret, object and geometry. The gedit save route checks the persisted bytes. | Installed, live · ASCII `visible-buffer-insert`, replay, `NO_LEASE` and `STALE_FRAME` at `fda5f98`. Fixture · Program insertion and focused gedit save controls. | The installed evidence covers insertion in gedit. Installed save coverage is absent from those receipts. |
| `standpoint_propose` Program click | `src/atspi.rs` gathers enabled controls scoped to the owned window or modal. `src/authority.rs` rechecks target identity, hit point and occlusion before dispatch. `observation.py` projects frame-scoped click IDs. | Fixture · `lab:tests/test_program_targets.py` covers dispatch, replay and stale, obscured, disabled or replaced controls. | Installed Program semantic click evidence is absent. |
| `standpoint_propose` Browser click and type | `coordinator.py::OwnedBrowser.execute` resolves a current ID. `src/cdp.rs::ProfilePort::owned_input` hit-tests and verifies focus or replacement. `coordinator.py::SessionActor._browser_settlement` checks the successor frame. | Installed, live · disposable browser clicks rejected stale frames and settled on fresh focus at `51412fe` and `089650b`. The later run joined the observed page value to the `field_value` digest. | Signed-in account actions are absent from these runs. |
| `standpoint_propose` visual gestures | `coordinator.py::_FacadeRegistry.__init__` registers `type_visible` and the `scroll`, `drag`, `double_click` and `right_click` kinds from `observation.py::POINTER_ACTIONS`, using shared definitions `VisualText`, `Point`, `ScrollDelta` and `Region` from `contracts/decision-v1.schema.json`. `contracts/tool-map.v1.json` declares these actions. `coordinator.py::SessionActor.propose` checks the current observation and coordinates. `src/authority.rs::visual_gesture` selects the native action. `coordinator.py::SessionActor._raster_effect` verifies the region change. | Fixture, live · GEST1 checks gedit scrolling, owned GTK selection and menus, and Unicode readback in GTK and a fresh Chrome tab. `lab:tests/test_bound_control.py::ProgramLive` checks zero dispatch on malformed, stale or foreign pointer requests and `UNPROVED` on a delivered no-op. | Installed visual gesture evidence is absent. The live witnesses use disposable apps and profiles. Clipboard `copy` and `paste` are deferred. |
| `standpoint_wait_verify` | `coordinator.py::SessionActor.verify` reports pending, attempts rejoin on unknown delivery and strips stale context. | Installed · repeated `SETTLED` result and evidence at `fda5f98`. | Pending recovery evidence is absent. |
| `window_summon/dismiss` | `control.py::BoundControl._window` checks lease and viewer. `cli.py::_ControlHost.window` compares workspaces. | Fixture · `test_dismiss_checks_summon_workspace_and_rejects_retired_viewer` checks movement and repeat dismissal. | The fixture uses a stub viewer. |
| Prepared VM discovery and lifecycle | `discovery.py::PreparedVmInventory` reads owner-private records via `prepared_vm.py::PreparedVmRegistry`. The registry verifies asset, launcher and viewer pins, reserves the guest, checks console ownership against the launcher identity and releases owned resources. | Fixture · `lab:tests/v/test_prepared_vm.py` covers bad pins, a foreign listener and launcher rollback. | Task-free MCP advertises discovery and open for prepared records. Installed guest boot evidence through MCP is absent here. |
| `endpoint_status/observe/propose/rejoin` | `mcp.py::EndpointControl.dispatch_mcp` binds selector, session and run, retains the input frame and emits PNG or terminal output. | Fixture · `test_only_matching_persisted_terminal_releases_credit` checks matching versus foreign rejoin. | These operations use separate endpoint MCP for a provisioned console. Installed guest effects are absent. |
| **CLI** · `mcp` / `control` | `cli.py::_serve_control` routes through `mcp.py::serve` or `control.py::serve_cli`. `--resident-lane` uses `control.py::ResidentControl` with a `decision_source.py::RecordedDecisionSource` for the editor. | Fixture · disabled planner refusal and raw-to-MCP alias replay. Installed, live · task-free MCP at `fda5f98`. | Resident and task-bound installed evidence is absent. |
| `tasks` | `cli.py::main` joins frozen IDs and task texts and prints ID, profile and text as TSV. | Static · command implementation. | Installed execution evidence is absent. |
| `run [--brain]` | `cli.py::_execute` selects a planner and seals output before close. `STANDPOINT_ACT_SOCKET` enables warm routes. `STANDPOINT_ACT_RECORDING` and `WENDER_REPLAY_FILE` select replay without a planner. | Static · command implementation and host test definitions. | Installed autonomous execution with an explicit local command is absent. |
| Intent / Program output | `task_profiles.py::Intent.from_text` parses operations, operands and ordinals. `task_profiles.py::Intent.program_files` computes append, copy, unique replacement and heading changes. | Fixture · `test_rewordings` and `test_append_honors_requested_line_ending`. | Generalized saved-byte results remain unproved. |
| Step / planner | `computer_use.py::ComputerUse.step` refreshes targets and checks effect and goal. `planner_adapter.py::PlannerAdapter.decide` checks deadline, command receipt and cleanup. | Fixture · image-mode command reply and recovery by matching native rejoin. | These fixtures use a mock host. |
| Readback / outcome | `goal_readback.py::browser_readback` joins frame, origin and key. `goal_readback.py::editor_readback` matches save to completion. `outcome.py::evidence` binds output hash and removal. `outcome.py::viewer_join` requires unique qualified visible paint per role. | Static · join logic. | Complete installed joins are absent. |
| Measurement | `measurement.py::_publish_run` seals numbered closed streams. `measurement.py::movement_join` credits exact frame, range and clock matches. | Fixture · closed manifest hashes and counts, plus latency and null-denominator controls. | Positive `useful_bytes` and end-to-end hook conformance are absent. |
| `doctor` | `cli.py::_doctor` and `cli.py::_doctor_planner` inspect the runtime, resident peer, tools and planner pins. `cli.py::_resident_doctor` exercises capture, save, stale refusal and cleanup. | Installed · runtime available and planner disabled at `51412fe`. | The provisioned resident-lane doctor remains unwitnessed. |
| `host` | `cli.py::_profile_request` calls `Client.profiles/profile_open`. `session.py::host_request` manages attachment, capture, input and teardown. | Static · profile host route. | Installed Host case execution is absent. |
| `host endpoint-*` | `cli.py::_endpoint_request` calls `Client.connect_endpoint`, verifies its peer and routes endpoint commands. | Static · CLI route. | CLI guest execution is absent. |
| **Bindings** · `_native` | `bindings/src/lib.rs::_native` exports Client, Session, Frame, installed-program resolution and browser identity, metadata and seed functions. | Fixture · ambiguity and root alias checks. Installed · gedit at `fda5f98`, seed refusal at `51412fe`, Chrome metadata at `089650b`. | The historical browser evidence uses generated fixtures. |
| `Client.verify_peer` | `src/ipc.rs::identify` and `src/ipc.rs::authenticate_with` check UID and, when pinned, socket identity before and after connect plus PID and birth. | Fixture · `pinned_socket_refuses_before_connect_and_rechecks_after` covers wrong inode, PID, birth and socket swaps. | Separate installed UID and identity-reply evidence is absent. |
| Keyring route | `src/environment.rs::Owned::secrets_route` starts a scoped `xdg-dbus-proxy` permitting `org.freedesktop.secrets` for an account-profile clone. `src/environment.rs::Owned::secrets_receipt` and `src/environment.rs::Owned::secrets_removal` expose route and teardown evidence. The caller can opt out. | Fixture · disposable signed-in cookie via native and MCP, opt-out and unreachable bus, route scoping, denial of a foreign name and proved cleanup. | Fresh and seed-handle profiles receive no route. A signed-in action on an actual account is absent. |
| Chrome profile | `src/profile.rs::Candidate::lease` locks the desktop root for the legacy path. `src/profile.rs::Candidate::copy_to` copies Local State, profile and journals. Owned clones pin source directories, permit running sources, retry changing files and report totals and skips. | Fixture · sibling-root lease and rename refusal. Installed, live · seed capture at `51412fe`, generated-profile copy, churn, refusals and cleanup at `089650b`. | Independent installed proof of the legacy idle-source lease is absent. |
| `Frame.describe/encode_png/ocr` | `src/vision.rs::Raster::describe` bounds changes. `src/vision.rs::Raster::crop` feeds `src/vision.rs::Crop::png` or bounded Tesseract. | Fixture · changed-frame, packed-extent and crop bounds. | Installed OCR accuracy evidence is absent. |
| `PreparedObservation.decode_live` | `bindings/src/grounding.rs::Preparation::decode_live` rechecks the publication after `src/planner/mod.rs::Retained::decode_live` resolves an eligible target. | Fixture · retained inventory checks known, foreign and unknown targets. | Live recheck evidence is absent. |
| `_proposal_digest` / `bindings/src/planner_runtime/mod.rs::_planner_run` | `bindings/src/grounding.rs::_proposal_digest` normalizes by mode. `bindings/src/planner_runtime/mod.rs::prepare_command` validates inputs. | Fixture · normalized Return and Tab produce distinct digests. Installed · proposal digest matched the journal at `fda5f98`. | Installed malformed planner reply evidence is absent. |
| **Binaries** · host | `src/bin/standpoint-host.rs::main` serves IPC and delegates viewer and dependency discovery to pinned checks. | Installed, live · resident at `fda5f98`. | The cited run did not exercise viewer discovery. |
| Checkbox | `src/atspi.rs::Checkbox::execute` invokes DoAction and polls checked state. | Static · implementation and ignored graphical test definitions. | Installed checkbox effect is absent. |
| Viewer | `src/bin/standpoint-viewer.rs::qualify` checks geometry and coverage before sampling pixels. `src/bin/standpoint-viewer.rs::EndpointForm::request` handles saved-console records. | Fixture · exact covered content versus resized, composited and Xwayland cases. | Live viewer paint and GUI evidence is absent. |
| VM gesture | `src/vm.rs::Viewer::deliver` requires an ACK and a changed-region digest. | Static · gesture implementation and external lab audit definitions. | Installed guest gesture and independent effect are absent. |
| **Packaging** · wheel | `install/linux/wheel_backend.py` classifies each committed path exactly once. `wheel_members` checks the exact shipped set plus generated members, regular modes, ELF markers and RECORD names, digests and sizes. | Fixture · `test_private_wheel_path_and_link_are_refused` checks valid, foreign, missing, linked and stale entries. Installed · prior wheel probes at `51412fe`. | Native installer evidence is separate. |
| Native release | `install/linux/install.sh` seals the installer in native mode. `src/bin/standpoint-install.rs::main` installs, verifies or uninstalls a pinned generation. | Static · release and installer implementation. | Historical wheel checks do not qualify the native installer. |
| Runtime | `runtime_identity.py::admit_native_runtime` and `runtime_identity.py::_extension` join RECORD, ABI, host and extension bytes and `BUILD_REVISION`. | Installed · matching revision admitted and altered revision refused at `51412fe`. | Historical evidence applies to the installed pair in the lab register. |
| Offline smoke harness | `.github/standpoint_smoke.py` stages a clean revision, uses private Bubblewrap namespaces, installs and checks identity and doctor, drives installed MCP, compares browser and gedit readbacks, checks stale refusal and audits cleanup. The GitHub workflow provisions the inputs. | Static · runner and workflow inspection. A passing harness run would provide installed evidence and live evidence for the GUI cases it executes. | Harness execution evidence is absent here. VM coverage requires approved assets, can skip, and checks guest raster and detach. |
| Public installation and operator docs | `README.md`, `AGENTS.md`, `CHANGELOG.md` and `docs/` describe support, install, MCP use and teardown. Cargo and Python manifests declare package and license metadata. | Static · docs and manifest inspection. | Docs describe procedures. Installed coverage is identified by the entries above. |
| Public contribution and security docs | `.github/ISSUE_TEMPLATE/bug_report.md` and `.github/pull_request_template.md` request reproduction, contrasts and redacted evidence. `CONTRIBUTING.md` describes checks. `SECURITY.md` documents private disclosure. The wheel classifies these as source-only. | Static · templates, policies and packaging inventory. | External submissions and disclosure workflow execution are unwitnessed. |

## Edges

- `contracts/control-v2.schema.json` → `contracts/launch-v1.schema.json` and `contracts/decision-v1.schema.json` → registry → `coordinator.py::SessionActor.dispatch` lease → `control.py::RequestStore.claim_observation` spends observation.
- `coordinator.py::TransportCoordinator._launch_list` → `discovery.py::BrowserInventory` → `bindings/src/lib.rs::browser_profile_metadata` → `src/profile.rs::Catalogue::scan_root`.
- `program.py::open_program` / `coordinator.py::open_browser` → Client image pins → `src/environment.rs::Owned::open_program` or `src/environment.rs::Owned::open_owned_browser`. `src/authority.rs::Service::open_owned_browser` → `src/profile.rs::Candidate::copy_to` → the owned browser profile.
- Program `coordinator.py::SessionActor.propose` → `program.py::_execute_edit` → `computer_use.py::exchange_proposal` → `bindings/src/lib.rs::Client::proposal` → `src/ipc.rs::handle` → `src/authority.rs::Job::run` joins binding/digest → `effects.py::verification_result` joins delivery/effect. Browser `coordinator.py::OwnedBrowser.execute` → `bindings/src/lib.rs::Session::browser_input` → `src/authority.rs::Binding::browser_input` consumes publication and rechecks document → CDP → `coordinator.py::SessionActor._browser_settlement` checks successor frame.
- `session.py::LinuxProfiles.stimulus` → `task_profiles.py::load_profile` checks seeds. `control.py::BoundControl._run_cycle` → `cli.py::_ControlHost.perform_step` → `computer_use.py::ComputerUse.step` with cancellation. `computer_use.py::_prepare_external` → `bindings/src/grounding.rs::_ground_prepare` binds frame to `src/authority.rs::Binding::ground_publication`. Planner → `bindings/src/planner_runtime/mod.rs::_planner_run` checks RGB and authority.
- `bindings/src/lib.rs::Session::capture` / ViewCapture → `src/ipc.rs::handle` → `src/authority.rs::Service::observation` → `src/authority.rs::Binding::sample_frame` → `src/x11.rs::captured` / `src/frame.rs::normalize` → IPC reply. `src/ipc.rs::receive` checks ID/extent/RGB digest, `src/ipc.rs::wire_call` attaches credit. `src/bin/standpoint-viewer.rs::Viewer::update` releases credit before paint → `cli.py::_RunViewer._record_event` checks identity/order/time. `src/ipc.rs::events::Sink` → `measurement.py::HookAssignment._collect` joins refs/clocks.
- `src/bin/standpoint-viewer.rs::EndpointForm::request` / `bindings/src/lib.rs::Client::endpoint_proposal` → pinned `src/ipc.rs::endpoint_dispatch` checks selector/run → `src/vm.rs::Viewer::new` checks bridge PID/UID/birth → `src/vm.rs::Viewer::prepare` and `src/vm.rs::Viewer::deliver` spend target on `org.standpoint.Viewport1` Sample/Gesture. `src/action.rs` limits `guest_key` to printable ASCII byte.
- `install/linux/release.py::manifest` → `standpoint.native-release/v1` → runtime and installer. `src/lib.rs::native::file_row` → `src/bin/standpoint-install.rs::verify_artifacts` checks pins.

## Findings

- **Open** · A signed-in Chrome account action over MCP is absent. Generic browser launches can report `private_profile` without owned input. Opens repeat reservation/receipts. Program bypasses `cli.py::_DynamicAllocation.argv`. Dynamic `pace`/`risk_ceiling` are echoed.
- **Open** · `control.py::Dispatcher.__init__` injects resume outside the schema. Task-free launches start no viewer to return control. `control.py::ResidentControl._propose` refuses Program with `UNSUPPORTED_CAPABILITY`.
- **Accepted limit** · `src/custody.rs::Holder` defaults to Ai. `Lease` checks optional Take/Return epochs. Uncertain delivery can block input.
- **Limits** · CDP flags enabled/editable fixed true after native filtering, effects empty. OCR blocks/description crops/reply `not_verified` empty. Hook `provider_inference_ns` null, `verified` reflects evidence presence. Legacy profile-open rejects proof page/viewer. Planner refuses network isolation. Enabled planner accepts schema-invalid null default.
- **Open** · Internal callers are absent for `Replay`, the `ObserveViewerWidget` variant of `src/authority.rs::Operation` and Python `bindings/src/lib.rs::browser_seed_identity`. The lab recorded an exact-release pin refusal on the historical installed-wheel pair. Current full paired qualification is absent.

## Existing reference

| Start here | Follow to |
|---|---|
| CLI and MCP | `standpoint/cli.py`, `standpoint/mcp.py` → `standpoint/control.py` |
| Engine and resident | `bindings/src/lib.rs` → `src/ipc.rs` → `src/bin/standpoint-host.rs` |
| Viewer | `src/bin/standpoint-viewer.rs` |
| Public catalogue and seeds | `profiles/public/tasks.json`, `profiles/public/fixtures/` |
| Runtime contracts | `contracts/`, `profiles/linux.json` |
| Packaging and native release | `install/linux/release.py` builds the release and writes the generated runtime manifest. `install/linux/wheel_backend.py` defines `install/linux/wheel_backend.py::SOURCE_FILES` and `install/linux/wheel_backend.py::SOURCE_ONLY`. |
| Qualification, docs and full index | In standpoint-lab at `lab.lock`, open `lab:docs/README.md`, `lab:catalogue/nodes.jsonl` or `lab:route/route_query.py`. |

The inventory below is generated from `contracts/tool-map.v1.json`. The installed smoke compares the running registry and native gesture inventory with those declarations. Actual run evidence appears in the smoke report.

<!-- BEGIN TOOL MAP INVENTORY -->
Call `standpoint_capabilities` for the active lanes, blockers and tool-map digest. Pass `detail: true` to retrieve the full map.

| Operation | MCP tool or CLI | Profile |
|---|---|---|
| `standpoint.capabilities` | `standpoint_capabilities` | D |
| `standpoint.launch.list` | `standpoint_launch_list` | D |
| `standpoint.session.open` | `standpoint_session_open` | D, P, R |
| `standpoint.session.list` | `standpoint_session_list` | D, P, R |
| `standpoint.session.close` | `standpoint_session_close` | D, P, R |
| `standpoint.observe` | `standpoint_observe` | D, P, R |
| `standpoint.propose` | `standpoint_propose` | D, P, R |
| `standpoint.wait_verify` | `standpoint_wait_verify` | D, P, R |
| `standpoint.session.resume` | `standpoint_session_resume` | D |
| `standpoint.window.summon` | `standpoint_window_summon` | P |
| `standpoint.window.dismiss` | `standpoint_window_dismiss` | P |
| `endpoint_status` | `endpoint_status` | E |
| `endpoint_observe` | `endpoint_observe` | E |
| `endpoint_propose` | `endpoint_propose` | E |
| `endpoint_rejoin` | `endpoint_rejoin` | E |
| `standpoint.cli.control` | `standpoint control` | CLI |
| `standpoint.cli.mcp` | `standpoint mcp` | CLI |
| `standpoint.cli.doctor` | `standpoint doctor` | CLI |
| `standpoint.cli.run` | `standpoint run` | CLI |
| `standpoint.cli.tasks` | `standpoint tasks` | CLI |
| `standpoint.cli.host.profiles` | `standpoint host profiles` | CLI |
| `standpoint.cli.host.profile-open` | `standpoint host profile-open` | CLI |
| `standpoint.cli.host.open` | `standpoint host open` | CLI |
| `standpoint.cli.host.attach` | `standpoint host attach` | CLI |
| `standpoint.cli.host.observe-profile` | `standpoint host observe-profile` | CLI |
| `standpoint.cli.host.capture` | `standpoint host capture` | CLI |
| `standpoint.cli.host.type` | `standpoint host type` | CLI |
| `standpoint.cli.host.key` | `standpoint host key` | CLI |
| `standpoint.cli.host.cancel` | `standpoint host cancel` | CLI |
| `standpoint.cli.host.close` | `standpoint host close` | CLI |
| `standpoint.cli.host.detach` | `standpoint host detach` | CLI |
| `standpoint.cli.host.endpoint-add` | `standpoint host endpoint-add` | CLI |
| `standpoint.cli.host.endpoint-list` | `standpoint host endpoint-list` | CLI |
| `standpoint.cli.host.endpoint-status` | `standpoint host endpoint-status` | CLI |
| `standpoint.cli.host.endpoint-open` | `standpoint host endpoint-open` | CLI |
| `standpoint.cli.host.endpoint-detach` | `standpoint host endpoint-detach` | CLI |
| `standpoint.cli.host.endpoint-retire` | `standpoint host endpoint-retire` | CLI |
| `standpoint.cli.host.endpoint-mcp` | `standpoint host endpoint-mcp` | CLI |

| Action | Lane | Profile | Surface | Status | Minimum proof | Reason |
|---|---|---|---|---|---|---|
| `click` | atspi | D, P, P-viewer | Program | active | state_changed |  |
| `type` | atspi | D, P, P-viewer | Program | active | edit_verified |  |
| `key` | atspi | D, P, P-viewer | Program | active | edit_verified, persistence_verified, state_changed |  |
| `copy` | atspi | D | Program | planned (N4) | state_changed | The public proposal contract needs explicit clipboard action routing. |
| `paste` | atspi | D | Program | planned (N4) | edit_verified | The public proposal contract needs explicit clipboard action routing. |
| `click` | cdp | D, P, P-viewer | Browser | active | state_changed |  |
| `type` | cdp | D, P, P-viewer | Browser | active | edit_verified |  |
| `key` | cdp | D, P, P-viewer | Browser | active | edit_verified, state_changed |  |
| `copy` | cdp | D | Browser | planned (N4) | state_changed | The public proposal contract needs explicit clipboard action routing. |
| `paste` | cdp | D | Browser | planned (N4) | edit_verified | The public proposal contract needs explicit clipboard action routing. |
| `select_window` | visual | D | Program | active | state_changed |  |
| `click_at` | visual | D | Program | active | region_changed |  |
| `type_visible` | visual | D | Program | active | region_changed |  |
| `key_visible` | visual | D | Program | active | region_changed |  |
| `scroll` | visual | D | Program | active | region_changed |  |
| `drag` | visual | D | Program | active | region_changed |  |
| `double_click` | visual | D | Program | active | region_changed |  |
| `right_click` | visual | D | Program | active | region_changed |  |
| `click_at` | visual | D | Browser | active | region_changed |  |
| `type_visible` | visual | D | Browser | active | region_changed |  |
| `key_visible` | visual | D | Browser | active | region_changed |  |
| `scroll` | visual | D | Browser | active | region_changed |  |
| `drag` | visual | D | Browser | active | region_changed |  |
| `double_click` | visual | D | Browser | active | region_changed |  |
| `right_click` | visual | D | Browser | active | region_changed |  |
| `guest_click` | guest | D | VM | active | state_changed |  |
| `type` | guest | D | VM | active | edit_verified |  |
| `key` | guest | D | VM | active | state_changed |  |
| `type` | visual | R | Program | active | edit_verified |  |
| `key` | visual | R | Program | active | persistence_verified |  |
| `wait` | visual | R | Program | active | read_only |  |
| `done` | visual | R | Program | active | persistence_verified |  |
| `guest_click` | guest | E | VM | active | state_changed |  |
| `guest_key` | guest | E | VM | active | state_changed |  |
| `type` | visual | CLI | Program | active | edit_verified |  |
| `key` | visual | CLI | Program | active | persistence_verified |  |

| Deferred native capability | Reason |
|---|---|
| `action:wait` | Recorded editor and internal planner control. Direct client wait uses verification and transport waits. |
| `action:done` | Recorded editor and internal planner control. Direct clients judge goal completion and close. |
| `action:copy` | Native clipboard support. Explicit clipboard actions await public proposal routing. |
| `action:paste` | Native clipboard support. Explicit clipboard actions await public proposal routing. |
| `visual:Copy` | Native clipboard support. Explicit clipboard actions await public proposal routing. |
| `visual:Paste` | Native clipboard support. Explicit clipboard actions await public proposal routing. |
| `visual_route:copy` | Native clipboard support. Explicit clipboard actions await public proposal routing. |
| `visual_route:paste` | Native clipboard support. Explicit clipboard actions await public proposal routing. |
<!-- END TOOL MAP INVENTORY -->
