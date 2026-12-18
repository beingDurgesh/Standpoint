# Standpoint truth map

REL33 `lab.lock` pins Lab `46eec70641a899324debdf2dbba630691472cf8e` [MEASURED]. Lab `d100177` records the aarch64 wheel, RECORD and extracted-wheel MCP handshake at Product `14c11b9` [CITED]. Installed exact-pair, hosted REL33 x86_64 and matched throughput are absent. [Release notes](CHANGELOG.md) · [Operations](docs/RUNBOOK.md)

## Promises

Bare Python paths use `standpoint/`.

| Surface | Owning implementation | Evidence and limits |
|---|---|---|
| MCP dispatch, capabilities and remedies | `protocol.py::OperationRegistry._normalize` locates field errors. `coordinator.py::TransportCoordinator._dispatch` binds and replays, `coordinator.py::TransportCoordinator._capabilities` projects lanes and blockers, and `control.py::project_reply_remedy` names recovery. | GTCX/CAPREMEDY/ISS35/AUDISS35/HV010 cover refusals. MU10 proves zero claims/dispatches for invalid fields [CITED]. HV021 bounds `src/lib.rs::Fault::wire`. Malformed endpoints return `invalid_message`. |
| Host calibration | `src/lib.rs::budget::Calibration::from_load` computes the budget scale. `control.py::_host_calibration` validates capabilities and doctor fields. | MU21 covers `raw_max_ratio`, `saturated` and `uncalibrated` with null diagnostics (Lab `63b8a4d` [CITED]). Installed and live x86_64 proof are absent. |
| MCP reply timing | `mcp.py::_tool_reply`, `mcp.py::_native_reply_spans` and `mcp.py::_timing_buckets` measure exclusive spans through encoding. `mcp.py::_native_window` omits proposal `pointer_park`. Run parking stays in native `cdp`. `mcp.py::_dispatch_components` partitions `dispatch_breakdown`. | PERF3 plants delay. TIM1 samples an installed build. TIM2/TIM3 join installation, wheel, runtime, native build and MCP revision [CITED]. D54TIM1 isolates successor projection. MU24 splits Program open/readiness, observe, OCR and bookkeeping (Lab `d42a6ee` [CITED]). Client wall and native Run clocks differ. Matched REL33 timing is absent. [Timing](docs/RUNBOOK.md#mcp-reply-timing) |
| Program and Browser discovery | `discovery.py::ProgramInventory.list` and `discovery.py::BrowserInventory.list` bind cursors. `src/environment.rs::program_roots` and `bindings/src/lib.rs::browser_profile_metadata` find entries. | Installed gedit `fda5f98`, Chrome `089650b` [CITED]. GAMES1 launch policy/replacement. Live pagination unproved. |
| Exact visual text by receiver | `observation.py::public_observation` projects `exact-text-single-line` and `exact-text-multiline`. `src/authority.rs::Binding::program_editable` reads focused AT-SPI state, and `src/cdp.rs::ProfilePort::insert_raster_text` binds Chrome DOM readback. | HV037 Lab-only evidence covers Chrome inputs/textareas, GTK editables and keymap-only fallback for unregistered Tk (Lab `6d57168` [CITED]). Installed proof absent. [Receiver limits](docs/RUNBOOK.md#insert-exact-text) |
| Owned clipboard | Profile D `standpoint_propose` routes `copy`, `paste`, Ctrl+C and Ctrl+V via `protocol.py::clipboard_action`. Compact and target-bearing observations can offer `private-clipboard-copy`/`private-clipboard-paste` via `observation.py::public_observation`. `src/authority.rs::Visual::execute_grounded` joins AT-SPI readback. `src/cdp.rs::ProfilePort::deliver_input` joins Chrome readback. | HV038 Lab `3dcf8ca` covers closed-schema diagnostics, focused receiver, X11 vacancy, concurrent session isolation and exact replacement/caret. Reverted paste is `UNPROVED` and the copy remains available [CITED]. Installed proof is absent. [Clipboard](docs/RUNBOOK.md#copy-and-paste-in-an-owned-session) |
| Session open and display custody | `coordinator.py::SessionActor.open` binds custody, `coordinator.py::_launch_recovery` projects remedies, and `session.py::_reserve_display` checks sockets. `src/environment.rs::Owned::open_program` and `src/environment.rs::Owned::open_owned_browser` share `src/authority.rs::with_open_budget`. `src/environment.rs::Owned::blocks_display` fences reuse. `src/authority.rs::WatchedWindows::start_program` enrolls windows. | HV019 sanitizes `LAUNCH_FAILED`. HV011 covers capacity/display `HOLD`. AUDISS39/HV012/AUDHV012/HV013 cover rollback/deadlines. MU18 live Tk covers sibling focus and unsent `drawable_obscured` (Lab `be56919` [CITED]). Live cutoff unproved. |
| Fresh Chrome on GPU-less x86_64 | `src/profile.rs::fresh_renderer_policy` selects SwiftShader after `src/profile.rs::swiftshader_bundle` validates the library/manifest. `src/cdp.rs::software_renderer_args` applies it to eligible fresh GPU-less X11, falls back to `--disable-gpu` when the bundle is unproved and preserves explicit switches. `src/cdp.rs::ProfilePort::pipe` isolates GPU stderr. | X86G hosted `f78cf6e` joins renderer, hover and `main` controls [CITED]. X86C covers pre-hover ACK failure. Hosted v0.0.32 release assets are recorded [CITED]. Hosted REL33 and matched renderer timing are absent. |
| Close, EOF and human return | `coordinator.py::SessionActor.request_close` binds context, `src/environment.rs::Owned::close_owned` and `src/environment.rs::Owned::census_escapes` drain groups, and `coordinator.py::TransportCoordinator._shutdown` fences EOF. `src/environment.rs::Group::close_with_term_grace` signals notified Chrome's leader before helpers. `coordinator.py::_browser_close_summary` and `coordinator.py::_program_close_summary` project phases. `coordinator.py::SessionActor.resume` binds fresh authority. | ISS29/AUDISS29/CL1 cover `graceful`/`group_drain`. MU11/MU30 cover disjoint phases and idle polling via `src/environment.rs::wait_idle`. MU34 Lab `e8d6992` covers leader exit, bounded helper grace and TERM-resistant reap on aarch64 [CITED]. HV002/AUDHV002/D60MCP/HV023 cover EOF, replay and `CLEANUP_UNPROVED`. HV025 covers handback (Lab `60989d1` [CITED]). Installed #89, handback and matched close timing are absent. [Phases](docs/RUNBOOK.md#browser-and-program-sessions) |
| Observation, raster and OCR | `src/cdp.rs::ProfilePort::first_paint_pending` and `src/authority.rs::Binding::capture` join paint readiness. `coordinator.py::SessionActor._await_visual` bounds recapture. `observation.py::_ocr` and `observation.py::_join_ocr_blocks` join `src/vision.rs::Raster::marks` to same-frame OCR/crops. `coordinator.py::TransportCoordinator._finish_context` strips nested bindings. `observation.py::CompactTargetPages` pages the compact inventory under `coordinator.py::SessionActor._observe_target_page`'s frame and lease check. | ISS71/MU2/MU12 bound pending paint. MU32 Lab `eaa8b00` covers delayed canvas paint and timeout with `tabs[].visual_status=visual_unpainted` [CITED]. I9/AUDISS41/MU9/MU19 cover OCR geometry/fallback. MU3 revokes failed raster offers. HV013 bounds capture/AX. HV022 checks context. HV047 Lab `CompactTargetPagingTests` covers retained IDs, mark recovery, omission counts and stale cursors. Installed MU32 x86_64 and Spanish OCR accuracy are absent. |
| Program semantic actions and visual readiness | `src/atspi.rs::ProgramReader::probe` bounds walks. `observation.py::_program_tree_cut` and `observation.py::_program_coverage` project `ax_coverage` for windows/sheets. Label clicks need `controls_complete` in `program.py::ProgramControls.control` and extent checks in `src/atspi.rs::click_receiver`. `program.py::_execute_edit` binds focus. `src/atspi.rs::Editable::proves_insert` and `coordinator.py::SessionActor._program_insert_effect` join readback. `observation.py::_program_raster_actions` and `src/authority.rs::ProgramEdit::joined_raster_input` bind raster custody. | HV035 covers `ax_viewport_unproved`, `ax_click_inventory_changed`, unread duplicate labels and moved receivers (Lab `1e11443` [CITED]). AXP1/HV004/AUDHV004/HV014/HV015/MU3 cover scoped offers. HV017/MU20 prove gedit Save As under `documents/` (Lab `06e1762` [CITED]). MU6/MU23 cover 1,024-byte saves with exact readback, `UNPROVED` without readback and contradiction fences (Lab `b186ed6`/`c908f0d` [CITED]). MU33 bounds viewer retries via `coordinator.py::SessionActor._probe_program` (Lab `a5a0d43` [CITED]). Installed gedit `fda5f98` [CITED]. Installed large edits, Save As, Calc and semantic clicks unproved. |
| Owned Browser actions | `coordinator.py::OwnedBrowser.execute` and `src/cdp.rs::ProfilePort::owned_input` bind document, hit and focus. `src/cdp.rs::ProfilePort::script_click_effect` witnesses change. `coordinator.py::SessionActor._browser_settlement` joins successors. `coordinator.py::_observe_failure` retains stages. | ISS78 hit-only is `UNPROVED`. WB1 verifies replacement and Enter (Wikipedia [CITED]). HV020 covers lost/retired/stale targets, unsent `STALE_FRAME`/`REFUSED` and `inspect_session`. CLK3/X86E/X86G and DMOB cover hover/edits. MU17 `src/cdp.rs::ProfilePort::refuse_raster_download` rejects qualified hits with `download_unproved`/`not_sent` (Lab `5b2b8ec` [CITED]). Signed-in effects absent. |
| Browser single-select and submit | `observation.py::public_target` projects bounded `targets[].select`. `src/cdp.rs::ProfilePort::select_input` uses exact label/value or navigation key. `src/cdp.rs::ProfilePort::handled_select_submit` witnesses trusted default-prevented submit. | BS1 covers readback, input/change events, `browser_option_absent`, `browser_option_ambiguous`, `browser_option_disabled` and reverted values (`UNPROVED`). ISS74 checks schema bounds. Ordinary Run selects refuse `unsupported_capability`. R19 covers reviewed native forms. |
| Browser tooltip, tabs and modal custody | `src/cdp.rs::ProfilePort::wait_for_tooltips` parks and `src/cdp.rs::ProfilePort::recheck_after_tooltip` refreshes the field. `observation.py::compact_browser_tabs` projects owned tabs. `src/cdp.rs::Port::dialog_event` binds modal identity. | BT1/BT2 cover parking, deadline and cancel. Persistent overlap yields `REFUSED`/`browser_tooltip_overlap`, `not_sent` (WB1 `observe_then_retry_action`). HV018/AUDISS45 check redirects and loader/owner. AUDHV003 withholds ambiguous dialog ACK. MU3 retains tab shortcuts. |
| Local documents and tab offers | `src/cdp.rs::LocalDocument::open` snapshots a symlink-free regular HTML/text file up to 64 KiB [MEASURED] for fresh owned Chrome `file:///` in an opaque origin. `src/cdp.rs::ProfilePort::owned_tab_input` rechecks tabs, document and foreground. History joins entry ID and URL. | HV033 covers local content, blank-tab reopen, file-URI hashes and refusals for wrong same-URL history, foreign focus or unoffered shortcuts (Lab `4d37a0a` [CITED]). Relative assets and installed qualification are absent. |
| Visual gestures and keys | `coordinator.py::SessionActor.propose` and `src/action.rs::Proposal::normalize_visual` bind actions. `src/authority.rs::Visual::execute_grounded` checks authority and `coordinator.py::SessionActor._raster_effect` checks change. | GEST1/DMOK exercise GTK, Chrome, Calculator, terminal and Blender. AUDISS11 covers revocation/fallback. `stale_target` refuses unsent. MU36 Lab canvas clicks settle with local paint and a stable perimeter. Outside, no-op and hover-only remain `UNPROVED`/`region_change_unproved`. ISS56/ISS58 require causal evidence. HV034 trusted-clear/timer shadow is test-only (Lab `d3a4170` [CITED]). HV005 checks XRes teardown. HV016 rejects reflow/transient successors. Installed gestures, original #56 rerun and hosted HV005 absent. |
| Wait and recovery | `coordinator.py::SessionActor.verify` and `coordinator.py::SessionActor._rejoin` bind original delivery and custody. `coordinator.py::_ProposalReady` and `coordinator.py::TransportCoordinator._draining_outcome` retain delivery state. `control.py::RequestStore._lookup` binds the claim. `mcp.py::_wait_proposal_reply` bounds cancelled RPC wait. | HV008/HV009, ISS40 and D60MCP cover exact replay and retired context. HV024 covers VM rejoin, unknown delivery and contradictory/foreign replay (Lab `69aece8` [CITED]). MU7 queued cancel returns `-32000` pre-input. Active wait ends by deadline or cancellation plus 100 ms [CITED], preserving delivered `SETTLED`/`UNPROVED` or pollable `ACCEPTED` (Lab `4259257` [CITED]). Installed replay `fda5f98` [CITED]. Installed MU7 timing and pool saturation unproved. |
| Chrome profile and keyring | `src/profile.rs::Candidate::lease` holds the idle root. `src/profile.rs::Candidate::copy_owned_to` preserves launch time. `src/environment.rs::Owned::secrets_route` scopes optional Secret Service. | Copies, churn, refusal and cleanup at `51412fe` and `089650b` [CITED]. Private fixtures cover secret scoping/removal. HV012 covers `profile_clone_timeout` and rollback. Installed legacy lease and signed-in effects remain unproved. |
| Prepared VM custody | `discovery.py::PreparedVmInventory` uses `prepared_vm.py::PreparedVmRegistry.list`, with default `verified: false`. Strict listing checks pins. `prepared_vm.py::PreparedVmRegistry.reserve` rechecks pins and accelerator availability before spawn. | HV046 covers listing, asset drift and KVM refusals (Lab `3852519c` [CITED]). Other fixtures cover `VM_PIN_MISMATCH`, foreign listeners and rollback. Installed boot, hosted x86 and live KVM HV046 proof are absent. |
| Prepared serial VM | `prepared_vm.py::PreparedVmRegistry.reserve` reserves the PTY. `coordinator.py::SerialVmActor._observe` publishes `text_screen`. `prepared_vm.py::_SerialConsole.perform` feeds `coordinator.py::SerialVmActor._settle_serial`. | Fixtures cover Firecracker admission, dual-reader refusal, replay, wrong assets and cleanup. Adapted x86_64 QEMU audit returned `INPUT_UNCERTAIN`. Unregistered guests give `VM_NOT_REGISTERED`. |
| Graphical VM and saved console | `mcp.py::EndpointControl.dispatch_mcp` and `src/ipc.rs::endpoint_dispatch` bind endpoint and run. `src/vm.rs::Viewer::deliver` requires guest ACK and changed-region digest. `cli.py::_endpoint_request` handles `endpoint-add --viewer-runtime`. `src/vm.rs::endpoint::Launch::prepare` verifies runtime pins before `endpoint-open` launches. | Fixtures cover replay, `foreign_endpoint_binding`, `guest_effect_missing` and viewer removal on detach. Guest liveness needs separate proof. MU25 covers pre-launch `viewer_runtime_pin_mismatch` on drift and preserved unpinned/prepared bindings (Lab `d5eeb60` [CITED]). Installed guest effect and CLI proof absent. |
| CLI and resident | `cli.py::_serve_control` selects MCP or CLI. `control.py::BoundControl._window` checks the lease. `cli.py::_private_socket_path` may relocate deep sockets. `cli.py::_try_reclaim_transport` checks owner and `coordinator.py::_TransportJournal`. | Historical install `fda5f98` and RN1 deep path [CITED]. AUDHV001 checks startup. HV023 requires reap/socket removal. Pending claims, live sockets and `INPUT_UNCERTAIN` retain custody. HV051 checks `cli.py::main` refusal and exception propagation (Lab `e31b82a` [CITED]). Installed HV023 proof is absent. |
| [Existing receiver handoff](docs/RUNBOOK.md#hand-over-an-existing-selection) | `cli.py::_ReceiverGrant` pins the operator file for `cli.py::_ReceiverAllocation`. `coordinator.py::_ReceiverActor` binds observations and proposals. `src/custody.rs::Receiver` checks the exclusive seat, window and grant. `src/cdp.rs::LinkedTab` holds the selected node and document. | HV026 supports linked Up/Down. Fixtures cover X11/Chrome readback, duplicate titles, revoke/detach (Lab `0293846` [CITED]). Operator-present signed-in qualification is absent. |
| Native attachment and outcome readback | `cli.py::_run_attached` handles attachment. `bindings/src/grounding.rs::Preparation::decode_live` rechecks publication. `goal_readback.py::browser_readback`, `goal_readback.py::editor_readback` and `outcome.py::editor_evidence` bind readback. | Mocks cover prepare/rejoin and post-close readback. Republication refuses `changed_ground_publication`. Installed attachment unproved. |
| Capture, peer and viewer identity | `src/authority.rs::Binding::sample_frame` samples X11. `src/ipc.rs::receive` checks extent/digest and `src/ipc.rs::authenticate_with` pins peers. `src/bin/standpoint-viewer.rs::qualify` checks paint geometry. `measurement.py::movement_join` joins clocks. | Fixtures cover `invalid_frame_digest`, `foreign_endpoint`, covered paint and closed streams. Installed peer, paint and positive `useful_bytes` joins absent. |
| Install and release | `install/linux/install.sh` checks wheels and refusal order. `install/linux/wheel_backend.py::pin_offline_release` re-pins CPython dependencies while preserving release digests. `install/linux/release.py::manifest` and `runtime_identity.py::admit_native_runtime` bind ABI. `.github/standpoint_smoke.py::browser_case` checks effect/custody. | X26/X27 cover private copy and abi3. MU22 covers wheel and native refusal precedence (Lab `03034d3` [CITED]). MU31 audits changelogs (Lab `1d30d4e` [CITED]). MU29 retains launch diagnostics via `src/environment.rs::with_launch_stderr` (Lab `f9d04b8` [CITED]). MU35 requires `absent` or a complete evidence receipt in `contracts/tool-map.v1.schema.json`. `tools/tool_map.py::validate_map` retains archived-map compatibility. Compiled map unchanged (Lab `bf992f0` [CITED]). |

## Bounded runs over MCP

`coordinator.py::TransportCoordinator._probe_mcp_run` and `protocol.py::negotiated_run` check host/build/map/schema/native policy. `coordinator.py::TransportCoordinator.enable_mcp_run` pairs `standpoint_run` with `result.run` on dynamic Profile D. RN1 keeps both on matched startup failure (`available=false`, remedy, unsent `REFUSED`) and withdraws both on mismatch. [Run operations](docs/RUNBOOK.md#run-a-bounded-plan) · [Run schema](contracts/standpoint-run-v1.schema.json)

| Component | Owning implementation | Evidence and limits |
|---|---|---|
| Execute, cancel and rejoin | `coordinator.py::TransportCoordinator._dispatch_run` binds an opaque context and retained frame. `coordinator.py::TransportCoordinator._run_native` checks custody/cancel/rejoin. `src/ipc.rs::pinned_run_capabilities` probes Run. | R13/AUDR13 cover sealed bodies/cancel. R14/AUDR14 cover withdrawal/stale grants/reply loss. R14 installed Browser `93f4476` `PASSED` with Chrome readback, `verified_prefix=3`, `dispatch_count=[1,1,0]`, `run_body_changed` and `CLOSED`/`owned_objects_absent=true` [CITED]. Missing/foreign rejoin keys return `unknown_run`. |
| GUI route admission | `src/ipc.rs::run_policy` advertises `atspi`, `cdp` and `visual`. `src/run_protocol.rs::admit` binds route, locator, proof and deadline. `src/ipc.rs::run_capabilities` publishes `cdp_steps`, mirrored in `tools/tool_map.py::run_capability_fixture`. | R01/AUDR01 parity, ISS75 offers and `activation_min_room_ms`. CDP activation click/Enter with state proof sends once and ends `UNPROVED`. Document proof requires navigation. MU27 Lab editable click/type settle on offers. Unoffered/select refuse `unsupported_capability`, covered offers `stale_browser_target`, editable click/non-Enter with document proof `unsupported_expectation`. `type` rejects controls except LF as `invalid_text`. |
| Grounding and GUI execution | `src/run_executor.rs::RunJob::execute`, `src/run_grounding.rs::Template::find` and `src/run_ax.rs::Reader::read` ground steps. `src/cdp.rs::current_control` and `src/cdp.rs::ProfilePort::run_edit_on` qualify Browser controls. `src/authority.rs::StagedRasterClick` and `src/run_grounding.rs::Grounding::committed` bind hover/baseline. `src/run_grounding.rs::BrowserRegion::paint` checks prompt point paint and perimeter. | MU28 title/no-title edits and unique rebind reach `COMPLETED` with readback. Overlap/ambiguous rebind refuse unsent. Post-input relabel is `UNPROVED` after one dispatch (Lab `ab2801f` [CITED]). ISS75 covers CDP, ISS77 AT-SPI/LF, R11 mixed continuation, GT1 Calculator and MU16 datalist (`unproved_browser_popup`). MU13 verifies tile repaint (Lab `129c861` [CITED]). MU36 Lab canvas Run also settles non-independent steps. Wrong tile, no-op, hover timer and MU5 remain `UNPROVED` with suffix `NOT_ATTEMPTED`. Installed route matrix absent. |
| Durable prefix and reactor | `src/run_journal.rs::Ledger::admit_run` claims scope. `src/run_journal.rs::Run::step_with_next` joins proof to the next intent. `src/run_reactor.rs::Owner::queue` serializes writers and `src/run_reactor.rs::PendingInput::send` rechecks authority. | R04/R05/AUDR05, HV006 and AUDHV007/R18 cover prefix, cancel and fences. R20's `src/run_executor.rs::RunJob::check_predecessor` requires completed and released custody. HV041 records room/handoff in private `standpoint.run.join/v1`. Shared `effective_return` stays unknown (Lab `b35872b` [CITED]). HV042 `src/run_reactor.rs::StepWindow::prepare_input` requires 4,000 ms initially and 3,500 ms on qualified focus rechecks [CITED]. Below-floor refusals are unsent. Overruns fence as `INPUT_UNCERTAIN` (Lab `a55630f` [CITED]). Installed MCP and hosted x86_64 HV042 proof are absent. |
| Reviewed templates and triggers | `src/run_skills.rs::Review::open` verifies [signed templates](contracts/standpoint-run-skill-v1.schema.json), `src/run_skills.rs::Review::qualify` verifies evidence and `src/run_executor.rs::RunJob::execute_skill` rechecks scope. PK1's test-only `src/run_executor.rs::standing::Gate` fences revocation. | R19 private signed B2 proves select/handled-submit, same-target wait and DOM/pixel readback. Changed rejoin inputs yield `run_body_changed`. Public `protocol.py::validate_run` refuses `skill`, `chain`, `settlement` and `max_in_flight`. PK1 is off in release. Native serial refuses `chain`. Production consent and installed MCP skill proof are absent. |
| Prepared serial plans | `coordinator.py::TransportCoordinator._project_run_routes` lists eligible prepared QEMU in `result.run.serial_sessions` with `min_room_ms.serial`. `src/ipc.rs::SerialSession::status` checks custody, `src/run_serial.rs::Serial::snapshot` binds the grant, and `src/ipc.rs::SerialSession::execute` drives nonce proof/rejoin. `src/run_serial.rs::Serial::close` checks removal. | R15/AUDGR15/AUDHV006 cover bad proof, `queue_overflow`, uncertainty and teardown. R17 records 11/11 serial, 2/2 pinned KVM, `SETTLED` poweroff and absent guest/PTY [CITED]. AUDR17 adds churn. Installed exact-pair KVM and matched timing are absent. |
| Passive profiles and hover canaries | `src/run_executor.rs::Report::record_shadow` records V1 votes. `src/cdp.rs::h1`/`src/cdp.rs::c1` probe hover/latch. `src/x11.rs::canvas` calibrates H3. Test-only `src/run_executor.rs::H0Scope` binds rest press. `src/run_executor.rs::OverlapScheduler` owns PS1. PV1 joins Browser and Program witnesses in `coordinator.py::SessionActor._legacy_shadow`. | PH0 checks motion-free press/release and guarded fallback. PH2 waits for predecessor terminal. PH3/AUDPH3 check local paint. SH0/AUDSH0 join oracle/trace/custody. PH1/PC1 default off, PG1 settlement off. PV1's `standpoint.legacy.shadow/v1` is private, default-off and passive. Fixtures cover paint, AT-SPI, hover-only change and replay. Promotion and matched timing are absent. |
| Lab timing and E2E comparisons | R16 joins identity, A/A, AB/BA and effect/custody. HV041 joins private records. E2E1/AUDE2E1/E2E2 compare scripted/proposal/Run. | E2E4 installed v0.0.19 Calculator `PASSED` 4/4 per arm, grouped B2 `SKIPPED` [CITED]. BT2 source `SETTLED` 7/7 and `CLOSED` [CITED]. E2E5 installed v0.0.24 web/tabs and Writer `PASSED`. Nautilus `FAILED`/`INPUT_UNCERTAIN`, arms `CLOSED`, grouped `SKIPPED` [CITED]. MU26 Lab `260e4bf` records grouped B2 `NOT_APPLICABLE` for absent/false chain and `FAILED` for a malformed offer [CITED]. Human time, signed-in effects and matched REL33 throughput are absent. |

## Edges

[Control](contracts/control-v2.schema.json), [launch](contracts/launch-v1.schema.json), [observation](contracts/observation-v1.schema.json), [decision](contracts/decision-v1.schema.json) and [live wire](contracts/wire.py) define request, frame and effect boundaries. `control.py::RequestStore.claim_observation` binds claims.

Program input crosses `computer_use.py::exchange_proposal`, `bindings/src/lib.rs::Client::proposal` and `src/authority.rs::Job::run`. Browser input crosses `bindings/src/lib.rs::Session::browser_input` and `src/authority.rs::Binding::browser_input`. `effects.py::verification_result` projects proof.

## Findings

Task-free MCP echoes `pace`/`risk_ceiling` and defaults to `--viewer none`. After private viewer Return, resume and observe. Interrupted handback can give `NO_LEASE`. Generic Chrome can lack owned input. Wayland gives `wayland_unsupported`. Unknown delivery fences input. Installed display concurrency is unproved. [Tool map](contracts/tool-map.v1.json)

<!-- BEGIN TOOL MAP INVENTORY -->
Call `standpoint_capabilities` for the active lanes, blockers and tool-map digest. Pass `detail: true` to retrieve the full map.
Profile D advertises `standpoint_run` and `result.run` together when the installed build, tool map and native run branch match.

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
| `standpoint.run` | `standpoint_run` | D |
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
| `copy` | atspi | D | Program | active | state_changed |  |
| `paste` | atspi | D | Program | active | edit_verified |  |
| `click` | cdp | D, P, P-viewer | Browser | active | state_changed |  |
| `type` | cdp | D, P, P-viewer | Browser | active | edit_verified |  |
| `key` | cdp | D, P, P-viewer | Browser | active | edit_verified, state_changed |  |
| `copy` | cdp | D | Browser | active | state_changed |  |
| `paste` | cdp | D | Browser | active | edit_verified |  |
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
<!-- END TOOL MAP INVENTORY -->
