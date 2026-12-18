# Standpoint truth map

REL29 `lab.lock` pins Lab `85106ba6283b40a3e5233662e532f4dbab103388` [MEASURED]. Installed exact-pair qualification is absent. [Release notes](CHANGELOG.md) · [Operations](docs/RUNBOOK.md)

## Promises

Bare Python paths resolve under `standpoint/`.

| Surface | Owning implementation | Evidence and limits |
|---|---|---|
| MCP dispatch, capabilities and remedies | `protocol.py::OperationRegistry._normalize` and `protocol.py::_violation` locate field errors. `control.py::Dispatcher._dispatch` and `coordinator.py::TransportCoordinator._dispatch` bind and replay. `coordinator.py::TransportCoordinator._capabilities` projects lanes, blockers and digest. `control.py::project_reply_remedy` and `control.py::serve_cli` project remedies. `mcp.py::_bound_proposal` rechecks custody. | GTCX, CAPREMEDY, ISS35/AUDISS35 and HV010 cover refusal parity and recovery states. MU10 proves zero claims/dispatches on invalid fields. HV021 uses `src/lib.rs::Fault::wire` and `src/lib.rs::Fault::cleanup_io` for typed, bounded faults. `mcp.py::EndpointControl.dispatch_mcp_call` redacts malformed endpoint input as `invalid_message`. |
| MCP reply timing | `mcp.py::_tool_reply`, `mcp.py::_native_reply_spans` and `mcp.py::_timing_buckets` measure exclusive spans through content encoding. `mcp.py::_native_window` omits proposal `pointer_park`. Native Run parking stays in `cdp`. | PERF3 plants delay. TIM1 samples installed v0.0.12 [CITED]. TIM2/TIM3 join live MCP revision, install receipt, wheel, runtime and native IDs. D54TIM1 isolates `dispatch_breakdown.successor_projection`. Reply timing, client wall and native Run measure distinct intervals. Matched REL29 timing is absent. [Timing](docs/RUNBOOK.md#mcp-reply-timing) |
| Program and Browser discovery | `discovery.py::ProgramInventory.list` and `discovery.py::BrowserInventory.list` scope cursors. `src/environment.rs::program_roots` admits executables and `bindings/src/lib.rs::browser_profile_metadata` reads Chrome metadata. | Installed gedit `fda5f98` and Chrome metadata `089650b` [CITED]. GAMES1 covers lifecycle, `unsupported_launch_policy` and `executable_replaced`. Live pagination is unproved. |
| Session open and display custody | `coordinator.py::SessionActor.open` binds custody. `coordinator.py::_launch_recovery` projects remedies and `session.py::_reserve_display` checks sockets. `src/environment.rs::Owned::open_program` and `src/environment.rs::Owned::open_owned_browser` share `src/authority.rs::with_open_budget`. `src/environment.rs::Owned::blocks_display` fences reuse. | HV019 sanitizes launch diagnostics. Unproved probes give `LAUNCH_FAILED`/`display_reservation_unavailable`. HV011 makes `display_range_exhausted` and `active_session_limit` terminal `HOLD` (`close_session_and_submit_new_request`). AUDISS39, HV012/AUDHV012 and HV013 cover rollback, clone reserve and deadlines. Admitted opens stay pollable. Live cutoff proof is absent. |
| Fresh Chrome on GPU-less x86_64 | `src/profile.rs::fresh_renderer_policy` uses SwiftShader after `src/profile.rs::swiftshader_bundle` validates library and manifest. `src/cdp.rs::software_renderer_args` preserves explicit switches. `src/cdp.rs::ProfilePort::pipe` isolates GPU diagnostics from primary CDP RPCs. | Unproved bundles use `--disable-gpu`. X86G hosted smoke at `f78cf6e` joins renderer/hover data and `main` controls [CITED]. X86C covers pre-hover ACK failure. Hosted REL29 and matched renderer timing are absent. |
| Close, EOF and human return | `coordinator.py::SessionActor.request_close` binds context. `src/environment.rs::Owned::close_owned`, `src/environment.rs::Owned::close_instance` and `src/environment.rs::Owned::census_escapes` drain groups/sessions. `coordinator.py::_browser_close_summary` and `coordinator.py::_program_close_summary` project phases. `coordinator.py::TransportCoordinator._shutdown` fences input. `coordinator.py::SessionActor.resume` checks return. | ISS29/AUDISS29 cover Browser `graceful`/`group_drain`. CL1 exercises Evince WM_DELETE_WINDOW, TERM/KILL and late reaping [CITED]. Optional `close_phases` report `elapsed_ns`/`outcome` and eligible Program `survivors`. MU11 adds Browser `cdp_release`, `group_term`, `group_reap`, `profile_cleanup` and event wake with poll fallback (Lab `093bc99` [CITED]). HV002/AUDHV002, D60MCP and HV023 cover EOF, replay and retained custody on `CLEANUP_UNPROVED`. Installed #89, matched REL29 phase timings and human-return proof are absent. |
| Observation, raster and OCR | `src/cdp.rs::ProfilePort::first_paint_pending` and `src/authority.rs::Binding::capture` join canvas and raster readiness. `coordinator.py::SessionActor._await_visual` bounds recapture. `observation.py::public_observation`, `observation.py::_ocr` and `observation.py::_join_ocr_blocks` project `src/vision.rs::Raster::marks` with same-frame OCR and eligible crop fallback (`observation.py::_label_retained_marks`, `src/vision.rs::Crop::ocr_bounded`). `coordinator.py::TransportCoordinator._finish_context` strips nested bindings. | ISS71/MU2 and MU12 cover pending paint and bounded blank canvas wait (Lab `10fd7a9` [CITED]). I9/AUDISS41/MU9 and MU19 cover OCR geometry, ambiguous blocks, fallback and compact limitations (`ocr_no_text`, `ocr_unavailable`, `ocr_block_ambiguous`, Lab `85106ba` [CITED]). MU3 revokes failed Program raster offers. HV013 bounds capture/AX. HV022 checks context placement. Spanish OCR accuracy and the original MU2 reproduction are absent. |
| Program semantic actions and visual readiness | `src/atspi.rs::ProgramReader::probe` bounds AX walks. `observation.py::_program_tree_cut` projects cuts. `program.py::_execute_edit` binds focus. `src/atspi.rs::Editable::proves_insert` and `coordinator.py::SessionActor._program_insert_effect` bind text, caret and receiver. `observation.py::_program_raster_actions`, `src/authority.rs::ProgramEdit::joined_raster_input` and `src/x11.rs::modal` check raster and modal custody. | AXP1 retains proved targets with `focus_then_observe` or `unavailable`. HV004/AUDHV004, HV014/HV015 and MU3 cover eligible offers. HV017 proves gedit Save As. DMOA covers Calc SUM/stale edits. MU6 private gedit proves inserts up to 1,024 bytes with buffer, caret and saved-file readback. Truncation, stale caret, receiver drift and unavailable readback yield unfenced `UNPROVED`/`program_effect` (Lab `b186ed6` [CITED]). Installed editor insert/save at `fda5f98` [CITED]. Installed MU6, Calc and semantic-click proof are absent. |
| Owned Browser actions | `coordinator.py::OwnedBrowser.execute` resolves a live receiver. `src/cdp.rs::ProfilePort::owned_input` binds document, hit and focus. `src/cdp.rs::ProfilePort::script_click_effect` witnesses same-document change. `coordinator.py::SessionActor._browser_settlement` joins the successor. `coordinator.py::_observe_failure` and `coordinator.py::SessionActor._browser_input_failure` retain failure stages. | ISS78 hit-only clicks stay `UNPROVED`. WB1 rebinds unique replacements and verifies Enter (Wikipedia [CITED]). HV020 observe `attachment_lost`, `retired_session` and `stale_target` yield `REFUSED`/`inspect_session`. Pre-send stale input gives `STALE_FRAME`, proved timeout gives `REFUSED`, both `not_sent`. Unproved successors retain ACK. CLK3/X86E/X86G and DMOB cover hover/edits. Signed-in effects are absent. |
| Browser single-select and submit | `observation.py::public_target` projects `targets[].select` with selection, bounded options and omission markers. `src/cdp.rs::ProfilePort::select_input` accepts exact label/value or navigation key. `src/cdp.rs::ProfilePort::handled_select_submit` witnesses trusted default-prevented submit. | BS1 covers readback, input/change events, `browser_option_absent`, `browser_option_ambiguous`, `browser_option_disabled` and reverted values (`UNPROVED`). ISS74 checks schema bounds. Ordinary Run selects refuse `unsupported_capability`. R19 covers reviewed native forms. |
| Browser tooltip, tabs and modal custody | `src/cdp.rs::ProfilePort::wait_for_tooltips` parks on an inert owned margin and `src/cdp.rs::ProfilePort::recheck_after_tooltip` refreshes the field. `src/cdp.rs::ProfilePort::dispatch_watched_tab_input` joins owned tab and document. `observation.py::compact_browser_tabs` projects tabs. `src/cdp.rs::Port::dialog_event` binds modal identity. | BT1/BT2 cover parking, deadlines and cancel. Overlap yields `REFUSED`/`browser_tooltip_overlap`, `not_sent` (WB1 `observe_then_retry_action`). HV018 covers attributed redirects. AUDISS45 checks loader/owner. AUDHV003 withholds ambiguous dialog ACK. MU3 retains eligible tab shortcuts. |
| Visual gestures and keys | `coordinator.py::SessionActor.propose` checks the frame and point. `src/action.rs::Proposal::normalize_visual` closes the action. `src/authority.rs::visual_gesture` builds it. `src/authority.rs::Visual::execute_grounded` rechecks grant, frame and epochs before `src/authority.rs::Binding::dispatch` sends. `coordinator.py::SessionActor._raster_effect` checks the change. `src/x11.rs::HoverDamage` bounds teardown and retires ambiguous connections. | GEST1/DMOK exercise GTK, Chrome, Calculator, terminal and Blender. AUDISS11 covers offer revocation and fallback. `stale_target` refuses pre-send. ISS56/ISS58 require a causal witness for settlement. HV005 checks XRes teardown. HV016 rejects reflow/transient successors. Installed gesture and hosted HV005 proof are absent. |
| Wait and recovery | `coordinator.py::SessionActor.verify` and `coordinator.py::SessionActor._rejoin` bind original delivery and live custody. `coordinator.py::TransportCoordinator._accepted`, `coordinator.py::_ProposalReady`, `coordinator.py::TransportCoordinator._run_tracked` and `coordinator.py::TransportCoordinator._draining_outcome` retain the deadline and terminal. `control.py::RequestStore._lookup` binds the claim. `mcp.py::_wait_proposal_reply` bounds the cancelled RPC wait. | HV008/HV009, ISS40 and D60MCP cover exact replay, retired context and no redispatch. HV024 restores graphical VM original-claim rejoin, retains unknown delivery with one attempt and fences contradictory/foreign replay (Lab `69aece8` [CITED]). MU7 queued cancellation returns `-32000` before input. Active cancellation caps the reply wait at the earlier of the original deadline and cancellation plus 100 ms [CITED]. It retains delivered `SETTLED`/`UNPROVED` or returns `ACCEPTED` with the original owner still pollable (Lab `4259257` [CITED]). Installed replay at `fda5f98` [CITED]. Installed MU7 timing and full-pool saturation proof are absent. |
| Chrome profile and keyring | `src/profile.rs::Candidate::lease` protects the idle legacy root. `src/profile.rs::Candidate::copy_owned_to` leaves readiness time. `src/environment.rs::Owned::secrets_route` scopes Secret Service for account clones and supports opt-out. | Copies, churn, refusal and cleanup at `51412fe` and `089650b` [CITED]. Private fixtures cover secret scoping/removal. HV012 covers `profile_clone_timeout` and rollback. Installed legacy lease and signed-in effects are absent. |
| Prepared VM custody | `discovery.py::PreparedVmInventory` reads `prepared_vm.py::PreparedVmRegistry`. It checks pins and binds guest/console. | Fixtures cover `VM_PIN_MISMATCH`, a foreign listener and rollback. Installed guest boot proof is absent. |
| Prepared serial VM | `prepared_vm.py::PreparedVmRegistry.reserve` reserves the PTY. `coordinator.py::SerialVmActor._observe` publishes `text_screen`. `coordinator.py::SerialVmActor._execute_serial` and `prepared_vm.py::_SerialConsole.perform` join at `coordinator.py::SerialVmActor._settle_serial`. | Fixtures cover Firecracker admission, dual-reader refusal, replay, wrong assets and live-group cleanup. An adapted x86_64 QEMU audit saw `INPUT_UNCERTAIN`. Unregistered guests give `VM_NOT_REGISTERED`. |
| Graphical VM and saved console | `mcp.py::EndpointControl.dispatch_mcp` binds the endpoint. `src/ipc.rs::endpoint_dispatch` checks selector/run. `src/vm.rs::Viewer::deliver` requires guest ACK and changed-region digest. | Fixtures cover custody, replay, `foreign_endpoint_binding` and `guest_effect_missing`. Detach proves viewer removal. Guest liveness needs its own witness. Installed guest effect and CLI proof is absent. |
| CLI and resident | `cli.py::_serve_control` selects MCP or raw CLI. `control.py::BoundControl._window` checks viewer and lease. `cli.py::_profile_request` and `cli.py::_endpoint_request` route host operations. `cli.py::_doctor` holds checked directories. `cli.py::_private_socket_path` may relocate deep sockets via `cli.py::_socket_roots`. `cli.py::_try_reclaim_transport` checks owner and `coordinator.py::_TransportJournal`. | Task-free install `fda5f98` and RN1 deep path [CITED]. AUDHV001 checks paired startup/directory replacement. HV023 requires proved teardown (including reaped failed probes with absent sockets). Pending claims, live sockets and `INPUT_UNCERTAIN` retain custody. Installed HV023 proof is absent. |
| Native attachment and outcome readback | `cli.py::_run_attached` handles attachments. `bindings/src/grounding.rs::Preparation::decode_live` rechecks publication. `goal_readback.py::browser_readback`, `goal_readback.py::editor_readback` and `outcome.py::editor_evidence` bind readback. | Mocks cover preparation, rejoin and post-cleanup readback. Republication refuses `changed_ground_publication`. Installed resident attachment proof is absent. |
| Capture, peer and viewer identity | `src/authority.rs::Binding::sample_frame` samples X11. `src/ipc.rs::receive` checks extent/digest and `src/ipc.rs::authenticate_with` pins the peer. `src/bin/standpoint-viewer.rs::qualify` checks visible geometry. `measurement.py::movement_join` joins references and clocks. | Fixtures cover `invalid_frame_digest`, `foreign_endpoint`, covered paint and closed measurement streams. Installed peer, viewer paint and positive `useful_bytes` joins are absent. |
| Install and release | `install/linux/install.sh` verifies X26 private-copy fallback. `install/linux/wheel_backend.py` checks inventory and RECORD. `install/linux/release.py::manifest`, `src/bin/standpoint-install.rs::verify_artifacts`, `runtime_identity.py::admit_native_runtime` and `src/bin/standpoint-install.rs::check_python_for` check artifacts, runtime and interpreter. `.github/standpoint_smoke.py::main` checks installed discovery. | REL29 verified `standpoint-0.0.29-cp312-abi3-linux_aarch64.whl`, RECORD and MCP handshake at `cca329636ddbdbe08759b0308e88e88036e84938` (Lab `ebc0cc9` [CITED]). X27 covers `_native.abi3.so` with CPython 3.14 [CITED]. Refusals include `python_abi_mismatch`, `python_identity_mismatch`, `artifact_drift`. REL29 installed exact-pair and hosted x86_64 proof are absent. |

## Bounded runs over MCP

`coordinator.py::TransportCoordinator._probe_mcp_run` checks host/runtime/map identity. `protocol.py::negotiated_run` checks revision, schema and native policy. `coordinator.py::TransportCoordinator.enable_mcp_run` publishes `standpoint_run` and `result.run` together on dynamic MCP Profile D. RN1 keeps both on matched startup failure (`available=false`, remedy, pre-dispatch `REFUSED`) and withdraws them on mismatch. Modes are `execute` and `rejoin` with MCP cancellation. [Run operations](docs/RUNBOOK.md#run-a-bounded-plan) · [Run schema](contracts/standpoint-run-v1.schema.json)

| Component | Owning implementation | Evidence and limits |
|---|---|---|
| Execute, cancel and rejoin | `coordinator.py::TransportCoordinator._dispatch_run` binds an opaque context and retained frame. `coordinator.py::TransportCoordinator._run_native` checks custody, cancels and rejoins. `src/ipc.rs::pinned_run_capabilities` probes the authenticated branch. | R13/AUDR13 cover sealed bodies and priority cancel. R14/AUDR14 cover discovery withdrawal, stale grants and lost reply. R14 installed Browser `93f4476` `PASSED` with matching Chrome readback, `verified_prefix=3`, `dispatch_count=[1,1,0]`, `run_body_changed` and `CLOSED` with `owned_objects_absent=true` [CITED]. Missing or foreign rejoin keys refuse `unknown_run`. |
| GUI route admission | `src/ipc.rs::run_policy` advertises `atspi`, `cdp` and `visual`. `src/run_protocol.rs::admit` binds route, locator, expectation and deadlines. Semantic ID/relation uses state or CDP document proof for click/key and value for type. Visual point/match uses region proof. `src/ipc.rs::run_capabilities` publishes `cdp_steps`, mirrored by `tools/tool_map.py::run_capability_fixture`. | R01/AUDR01 cover schema/native parity. ISS75 checks offers, `activation_min_room_ms` and zero-dispatch refusals. CDP activation click/Enter with state proof send once and end `UNPROVED`. Document proof settles verified navigation. Unoffered/select targets give `unsupported_capability`. Editable click/non-Enter with document proof gives `unsupported_expectation`. Control characters except LF in `type` give `invalid_text`. |
| Grounding and GUI execution | `src/run_executor.rs::RunJob::execute`, `src/run_grounding.rs::Template::find` and `src/run_ax.rs::Reader::read` ground steps. `src/cdp.rs::ProfilePort::run_edit_on` and `src/run_executor.rs::Delivery::browser_transition` bind proof. `src/authority.rs::StagedRasterClick` and `src/run_grounding.rs::Grounding::committed` bind hover/baseline. | ISS75 CDP, ISS77 AT-SPI/LF refusal. MU16 binds datalist Run clicks once. `standpoint_observe` lists `unproved_browser_popup:datalist-<id>` in top-level `limitations` for retained targets. Proposal typing refuses `unproved_browser_popup` pre-input (Lab `60ef611` [CITED]). MU13 settles `independent: true` Browser `click_at` point/region steps on isolated clicked-tile repaint. Wrong-tile, no-op, delayed hover-timer, non-independent MU5 and proposals were `UNPROVED`. Stopped Run suffixes `NOT_ATTEMPTED` (Lab `129c861` [CITED]). WB1 rebinds native edits. Live Run field replacement ends `UNPROVED` after one dispatch [CITED]. R11 mixed continuation. GT1 Calculator. Installed matrix absent. |
| Durable prefix and reactor | `src/run_journal.rs::Ledger::admit_run` claims plan/scope. `src/run_journal.rs::Run::step` persists terminal proof. `src/run_journal.rs::Run::step_with_next` joins exact next intent. `src/run_reactor.rs::Owner::queue` serializes writers and `src/run_reactor.rs::PendingInput::send` rechecks authority. | R04/R05/AUDR05 cover partial prefix, missing terminal, cancel and uncertain writes. HV006 bounds callers. AUDHV007/R18 cover legacy replay, reservation, paired sync and `run_fenced`. R20's `src/run_executor.rs::RunJob::check_predecessor` binds a scoped completed predecessor and released custody. HV041's `src/run_journal.rs::ReceiptTiming` and `src/run_reactor.rs::InputCheck` log admission room, refusal index and per-check room/handoff in private `standpoint.run.join/v1`. Shared reply projection keeps `effective_return` unknown (Lab `b35872b` [CITED]). |
| Reviewed templates and triggers | `src/run_skills.rs::Review::open` verifies a [signed skill template](contracts/standpoint-run-skill-v1.schema.json). `src/run_skills.rs::Review::qualify` verifies signed qualification evidence. `src/run_executor.rs::RunJob::execute_skill` checks live holder/scope and replays the expansion. PK1's test-only `src/run_executor.rs::standing::Gate` reserves uses durably and fences revocation. | R19 private signed B2 fixtures prove select/handled-submit with a same-target wait and DOM/pixel readback. Changed rejoin inputs yield `run_body_changed`. Public `protocol.py::validate_run` refuses `skill`, `chain`, `settlement` and `max_in_flight`. PK1 is off in release. Native serial refuses `chain`. Production consent and installed MCP skill proof are absent. |
| Prepared serial plans | `coordinator.py::TransportCoordinator._project_run_routes` lists eligible prepared QEMU sessions in `result.run.serial_sessions` with `min_room_ms.serial`. `src/ipc.rs::SerialSession::status` checks custody, `src/run_serial.rs::Serial::snapshot` binds the grant, and `src/ipc.rs::SerialSession::execute` drives nonce proof/rejoin. `src/ipc.rs::commit_serial_refusal` journals zero-dispatch refusals and `src/run_serial.rs::Serial::close` checks guest/PTY removal. | R15/AUDGR15/AUDHV006 cover invalid proof, `queue_overflow`, uncertainty and teardown. Paired R17 covers 11/11 serial route cases and 2/2 pinned KVM cases with `SETTLED` poweroff and absent guest/PTY [CITED]. AUDR17 adds churn and descendant cleanup. Proof of installed exact-pair KVM and matched timings is absent. |
| Passive profiles and hover canaries | `src/run_executor.rs::Report::record_shadow` records V1 votes. `src/cdp.rs::h1`/`src/cdp.rs::c1` probe hover/latch. `src/authority.rs::canvas`/`src/x11.rs::canvas` calibrate H3. Test-only `src/run_executor.rs::H0Scope` and `src/run_executor.rs::rest_ack` bind rest press. `src/run_executor.rs::OverlapScheduler` and `src/run_journal.rs::overlap` own PS1. PV1 joins `src/cdp.rs::ClickFeedback::evidence` and `src/authority.rs::program_click_feedback` via `coordinator.py::SessionActor._legacy_shadow`. | PH0 checks motion-free press/release, guarded hover fallback and lane retirement. PH2 waits for predecessor terminal after test-only motion. PH3/AUDPH3 check local paint/fallback. SH0/AUDSH0 join oracle, trace and custody. PH1/PC1 default off, PG1 settlement off. PV1's `standpoint.legacy.shadow/v1` is private, default-off and passive. Fixtures cover paint, AT-SPI, hover-only changes and replay. Live promotion and matched timing are absent. |
| Lab timing and E2E comparisons | R16 joins identity, A/A, AB/BA, independent effect and custody. HV041 joins private Run records by call and plan. E2E1/AUDE2E1/E2E2 compare scripted, proposal and Run routes. | E2E4 installed v0.0.19 Calculator `PASSED` 4/4 per arm, grouped B2 `SKIPPED` [CITED]. BT2 source `SETTLED` 7/7 and `CLOSED` [CITED]. E2E5 installed v0.0.24 scripted/single `PASSED` web journey, tabs and Writer, Nautilus `FAILED`, grouped `SKIPPED` [CITED]. Human time, signed-in effects and matched REL29 throughput are absent. |

## Edges

- [Control](contracts/control-v2.schema.json), [launch](contracts/launch-v1.schema.json), [observation](contracts/observation-v1.schema.json), [decision](contracts/decision-v1.schema.json) and [live wire](contracts/wire.py) define request, frame and effect boundaries. `coordinator.py::SessionActor.dispatch` and `control.py::RequestStore.claim_observation` bind live claims.
- Program input crosses `computer_use.py::exchange_proposal`, `bindings/src/lib.rs::Client::proposal` and `src/authority.rs::Job::run` to `effects.py::verification_result`. Browser input crosses `bindings/src/lib.rs::Session::browser_input` and `src/authority.rs::Binding::browser_input`.
- Runtime identity binds manifest, interpreter, dependencies, extension and host. [Install digests](docs/AGENT_INSTALL.md#bootstrap-once) · [Lab pin](docs/RUNBOOK.md#release-qualification)

## Findings

Task-free MCP echoes `pace`/`risk_ceiling` and omits the human-return viewer. Generic Chrome can lack owned input. Unknown delivery fences input. Installed concurrent-display and exact-pair proof are absent.

`standpoint run --task-file` is the CLI entry for native attachment and recorded editor invocations. `tools/tool_map.py::check_projections` verifies the generated inventory against the [tool map](contracts/tool-map.v1.json).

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
