# Standpoint truth map

REL27 pins exact-release Lab at `67e60c8b53ec88fe60efa35aadca12baa32aa2d0` in `lab.lock` [MEASURED]. Full installed exact-pair qualification is absent. [Release notes](CHANGELOG.md) · [Operations](docs/RUNBOOK.md)

## Promises

Bare Python paths resolve under `standpoint/`.

| Surface | Owning implementation | Evidence and limits |
|---|---|---|
| MCP dispatch, capabilities and remedies | `protocol.py::OperationRegistry._normalize` and `protocol.py::_violation` validate and locate field errors. `control.py::Dispatcher._dispatch` and `coordinator.py::TransportCoordinator._dispatch` bind and replay. `coordinator.py::TransportCoordinator._capabilities` projects lanes, blockers and map digest. `control.py::project_reply_remedy` and `control.py::serve_cli` project remedies. `mcp.py::_bound_proposal` rechecks custody. | MU10 checks bad launch and expectation fields with zero dispatches/claims [CITED]. GTCX, CAPREMEDY, ISS35/AUDISS35 cover refusal parity. HV010 preserves `HOLD`, `STALE_FRAME`, `NO_LEASE` and `INPUT_UNCERTAIN`. Foreign or malformed contexts yield `invalid_context`. HV021 adds typed `src/lib.rs::Fault::wire` and bounded `src/lib.rs::Fault::cleanup_io`, preserves legacy scalar detail and redacts malformed endpoint input in `mcp.py::EndpointControl.dispatch_mcp_call` (`invalid_message`). |
| MCP reply timing | `mcp.py::_tool_reply`, `mcp.py::_native_reply_spans` and `mcp.py::_timing_buckets` account for exclusive spans through encoding. `mcp.py::_native_window` excludes proposal `pointer_park`. Run parking stays in native `cdp`. | PERF3 plants a delay. D54TIM1 isolates `dispatch_breakdown.successor_projection`. TIM1 samples installed v0.0.12 [CITED]. TIM2/TIM3 and Lab's timing driver join live MCP revision to install receipt, wheel, runtime and native release identities. Reply, client wall and native Run measure separate intervals. Matched REL27 timing is absent. [Timing](docs/RUNBOOK.md#mcp-reply-timing) · [Schema](contracts/timing-v1.schema.json) |
| Program and Browser discovery | `discovery.py::ProgramInventory.list` and `discovery.py::BrowserInventory.list` scope cursors to queries. `src/environment.rs::program_roots` admits trusted executables. `bindings/src/lib.rs::browser_profile_metadata` reads Chrome metadata. | Installed gedit `fda5f98` and Chrome metadata `089650b` [CITED]. GAMES1 covers open/click/close, `unsupported_launch_policy` and `executable_replaced`. Live pagination proof is absent. |
| Session open and display custody | `coordinator.py::SessionActor.open` binds custody, `coordinator.py::_launch_recovery` projects remedies, and `session.py::_reserve_display` checks sockets. `src/environment.rs::Owned::open_program` and `src/environment.rs::Owned::open_owned_browser` share `src/authority.rs::with_open_budget`. `src/environment.rs::Owned::blocks_display` fences reuse. | HV019 sanitizes `error_detail`/`open_attempt`. Unproved display probes give `LAUNCH_FAILED`/`display_reservation_unavailable`. HV011 makes `display_range_exhausted` and `active_session_limit` terminal `HOLD` with `close_session_and_submit_new_request`. AUDISS39, HV012/AUDHV012 and HV013 cover rollback, clone reserve and shared deadline. Admitted opens remain pollable. Current live cutoff proof is absent. |
| Fresh Chrome on GPU-less x86_64 | `src/profile.rs::fresh_renderer_policy` selects SwiftShader after `src/profile.rs::swiftshader_bundle` validates the library and manifest. `src/cdp.rs::software_renderer_args` preserves explicit switches. `src/cdp.rs::ProfilePort::pipe` isolates GPU diagnostics from primary CDP RPCs. | Eligible fresh launches with an unproved bundle use `--disable-gpu`. X86G hosted smoke at `f78cf6e` joins sanitized renderer/hover data and `main` controls [CITED]. X86C covers pre-hover ACK failure. Hosted REL27 and isolated renderer timing/effect proof are absent. |
| Close, EOF and human return | `coordinator.py::SessionActor.request_close` binds context. `src/environment.rs::Owned::close_owned`, `src/environment.rs::Owned::close_instance` and `src/environment.rs::Owned::census_escapes` drain sessions, groups and escapees. `coordinator.py::_browser_close_summary` and `coordinator.py::_program_close_summary` project phases. `coordinator.py::TransportCoordinator._shutdown` fences input. `coordinator.py::SessionActor.resume` checks human return. | ISS29/AUDISS29 cover Browser `graceful`/`group_drain`. CL1 covers Program WM_DELETE_WINDOW, TERM/KILL and late reaping with installed Evince [CITED]. Optional `close_phases` expose `elapsed_ns`/`outcome` and eligible Program `survivors`. `CLEANUP_UNPROVED` can carry `program_residual` and display disposition. HV002/AUDHV002 and D60MCP cover EOF custody and replay/fresh-ID retry. HV023 separates settled fences from delivery uncertainty and preserves unproved custody. Installed #89, matched phase timings and human-return proof are absent. |
| Observation, raster and OCR | `src/cdp.rs::ProfilePort::first_paint_pending` and `src/authority.rs::Binding::capture` check readiness. `coordinator.py::SessionActor._await_visual` bounds recapture. `observation.py::public_observation`, `observation.py::_ocr` and `observation.py::_label_retained_marks` project `src/vision.rs::Raster::marks` and `src/vision.rs::Crop::ocr_bounded`. `coordinator.py::TransportCoordinator._finish_context` strips nested bindings. | ISS71/MU2 cover pending paint and blank frames. HV013 bounds capture/AX. I9/AUDISS41/MU9 cover OCR/marks. MU3 revokes raster offers on Program image failure/replay. HV022 checks bound observe and context-free open/propose views. Spanish OCR accuracy and original MU2 reproduction are absent. |
| Program semantic actions and visual readiness | `src/atspi.rs::ProgramReader::probe` bounds AX walks and Controls readback. `observation.py::_program_tree_cut` projects `ax_tree_cut`. `program.py::_execute_edit` binds focus. `src/atspi.rs::Editable::proves_insert` checks text/caret. `observation.py::_program_raster_actions` and `src/authority.rs::ProgramEdit::joined_raster_input` require a witness. `src/x11.rs::modal` rechecks ancestry, inventory and focus. | AXP1 retains proved targets, marks cuts (`focus_then_observe` or `unavailable`) and withholds shifted Writer controls. Private Writer, Nautilus, Evince and Calc runs [CITED]. HV017 verifies gedit Save As via Enter/Return. DMOA covers Calc SUM/stale edits. HV004/AUDHV004 and HV014/HV015 cover hint refusal and AX readiness. MU3 keeps proved offers in eligible views. Foreign editables refuse `invalid_editable_target`. Installed editor insert/save at `fda5f98` [CITED]. Installed Calc and semantic-click proof is absent. |
| Owned Browser actions | `coordinator.py::OwnedBrowser.execute` resolves a live receiver. `src/cdp.rs::ProfilePort::owned_input` binds document, hit and focus. `src/cdp.rs::ProfilePort::script_click_effect` witnesses same-document change. `coordinator.py::SessionActor._browser_settlement` joins the successor. `coordinator.py::_observe_failure` and `coordinator.py::SessionActor._browser_input_failure` retain failure stages. | ISS78 leaves hit-only clicks `UNPROVED`. WB1 rebinds unique replacements and checks Enter destination (Wikipedia proposal readback [CITED]). HV020 maps `attachment_lost`, `retired_session` and `stale_target` on observe to `REFUSED`/`inspect_session`. On input, pre-send `stale_target` gives `STALE_FRAME`, proved timeout gives `REFUSED`, both `not_sent`. Unproved successors retain ACK evidence. CLK3/X86E/X86G and DMOB cover hover and edits. Signed-in effects are absent. |
| Browser single-select and submit | `observation.py::public_target` projects `targets[].select` with selection, bounded options and omission markers. `src/cdp.rs::ProfilePort::select_input` accepts exact label/value or navigation key. `src/cdp.rs::ProfilePort::handled_select_submit` witnesses trusted default-prevented submit. | BS1 covers readback, input/change events, `browser_option_absent`, `browser_option_ambiguous`, `browser_option_disabled` and reverted values (`UNPROVED`). ISS74 checks full/compact schema bounds. Ordinary Run select steps refuse `unsupported_capability`. R19's reviewed native form path is below. |
| Browser tooltip, tabs and modal custody | `src/cdp.rs::ProfilePort::wait_for_tooltips` parks on an inert owned margin. `src/cdp.rs::ProfilePort::recheck_after_tooltip` refreshes the field. `src/cdp.rs::ProfilePort::dispatch_watched_tab_input` joins owned tab and document. `observation.py::compact_browser_tabs` projects tabs. `src/cdp.rs::Port::dialog_event` preserves modal identity. | BT1/BT2 cover parking, tight room and cancellation. Persistent overlap yields `REFUSED`, `browser_tooltip_overlap`, `not_sent` and WB1's `observe_then_retry_action`. HV018 witnesses attributed meta, header and script redirects in the initiating tab. AUDISS45 checks loader/owner negatives. AUDHV003 withholds ambiguous dialog ACK. MU3 keeps eligible full-form tab shortcuts. |
| Visual gestures and keys | `coordinator.py::SessionActor.propose` checks the frame and point. `src/action.rs::Proposal::normalize_visual` closes the action. `src/authority.rs::visual_gesture` builds it. `src/authority.rs::Visual::execute_grounded` rechecks grant, frame and epochs before `src/authority.rs::Binding::dispatch` sends. `coordinator.py::SessionActor._raster_effect` checks the change. `src/x11.rs::HoverDamage` bounds teardown and retires ambiguous connections. | GEST1/DMOK exercise GTK, Chrome, Calculator, terminal and Blender. AUDISS11 covers revoked offers and drawable fallback. `stale_target` refuses before dispatch. ISS56/ISS58 retain `UNPROVED` for effects without a causal witness. HV005 uses an independent XRes census with omitted-destroy and buffered-motion contrasts. HV016 joins stable owned Program successors and rejects reflow or transient receivers. Installed gesture and hosted HV005 proof is absent. |
| Wait and recovery | `coordinator.py::SessionActor.verify` and `coordinator.py::SessionActor._rejoin` recover delivery. `coordinator.py::TransportCoordinator._accepted` journals the `coordinator.py::_ProposalReady` deadline. `coordinator.py::TransportCoordinator._run_tracked` retires a late frame and `coordinator.py::TransportCoordinator._draining_outcome` replays the terminal. `control.py::RequestStore._lookup` checks the claim. | HV008 covers proof replay and retired context, ISS40 covers projection expiry, and HV009 checks original token, scope, principal, binding and pre-normalization request. Historical replies omit successor authority. Mismatches can yield `REQUEST_ID_CONFLICT`, `invalid_context` or `UNCERTAIN_OUTCOME`. D60MCP covers recovery without redispatch. Installed replay at `fda5f98` [CITED]. |
| Chrome profile and keyring | `src/profile.rs::Candidate::lease` protects the idle legacy root. `src/profile.rs::Candidate::copy_owned_to` leaves readiness time. `src/environment.rs::Owned::secrets_route` scopes Secret Service for account clones and supports opt-out. | Seed and generated clone copy, churn, refusal and cleanup at `51412fe` and `089650b` [CITED]. Disposable fixtures cover secret scoping and removal. HV012 covers `profile_clone_timeout` and proxy rollback. Installed legacy lease and signed-in effects remain open. |
| Prepared VM custody | `discovery.py::PreparedVmInventory` reads `prepared_vm.py::PreparedVmRegistry`. It checks pins and binds guest/console. | Fixtures cover `VM_PIN_MISMATCH`, a foreign listener and rollback. Installed guest boot proof is absent. |
| Prepared serial VM | `prepared_vm.py::PreparedVmRegistry.reserve` reserves the PTY. `coordinator.py::SerialVmActor._observe` publishes `text_screen`. `coordinator.py::SerialVmActor._execute_serial` and `prepared_vm.py::_SerialConsole.perform` join at `coordinator.py::SerialVmActor._settle_serial`. | Fixtures cover Firecracker admission, dual-reader refusal, replay, wrong assets and live-group cleanup. An adapted x86_64 QEMU audit saw `INPUT_UNCERTAIN`. Unregistered guests give `VM_NOT_REGISTERED`. |
| Graphical VM and saved console | `mcp.py::EndpointControl.dispatch_mcp` binds the endpoint. `src/ipc.rs::endpoint_dispatch` checks selector/run. `src/vm.rs::Viewer::deliver` requires guest ACK and changed-region digest. | Fixtures cover custody, replay, `foreign_endpoint_binding` and `guest_effect_missing`. Detach proves viewer removal. Guest liveness needs its own witness. Installed guest effect and CLI proof is absent. |
| CLI and resident | `cli.py::_serve_control` selects MCP or raw CLI. `control.py::BoundControl._window` checks viewer and lease. `cli.py::_profile_request` and `cli.py::_endpoint_request` route host operations. `cli.py::_doctor` holds checked directories. `cli.py::_private_socket_path` may relocate deep sockets via `cli.py::_socket_roots`. `cli.py::_try_reclaim_transport` checks owner and `coordinator.py::_TransportJournal`. | Task-free install `fda5f98` and RN1 installed deep path [CITED]. AUDHV001 checks paired startup and directory replacement. HV023 reclaims abandoned transport only after proved teardown and holds pending claims, surviving sockets and `INPUT_UNCERTAIN`. A reaped failed startup probe with an absent socket can retire. Installed HV023 proof is absent. |
| Native attachment and outcome readback | `cli.py::_run_attached` handles attachments. `bindings/src/grounding.rs::Preparation::decode_live` rechecks publication. `goal_readback.py::browser_readback`, `goal_readback.py::editor_readback` and `outcome.py::editor_evidence` bind readback. | Mocks cover preparation, rejoin and post-cleanup readback. Republication refuses `changed_ground_publication`. Installed resident attachment proof is absent. |
| Capture, peer and viewer identity | `src/authority.rs::Binding::sample_frame` samples X11. `src/ipc.rs::receive` checks extent/digest and `src/ipc.rs::authenticate_with` pins the peer. `src/bin/standpoint-viewer.rs::qualify` checks visible geometry. `measurement.py::movement_join` joins references and clocks. | Fixtures cover `invalid_frame_digest`, `foreign_endpoint`, covered paint and closed measurement streams. Installed peer, viewer paint and positive `useful_bytes` joins are absent. |
| Install and release | `install/linux/install.sh` verifies X26 private-copy fallback. `install/linux/wheel_backend.py` checks inventory and RECORD. `install/linux/release.py::manifest` pins generation. `src/bin/standpoint-install.rs::verify_artifacts` and `runtime_identity.py::admit_native_runtime` verify assets/runtime. `src/bin/standpoint-install.rs::check_python_for` admits interpreters. `.github/standpoint_smoke.py::main` checks installed discovery. | REL27 verified `standpoint-0.0.27-cp312-abi3-linux_aarch64.whl`, RECORD and MCP handshake at `aa04419e4a290d544f491ff08d22413d4efdec7d` [CITED]. X27 admits trusted CPython via `_native.abi3.so`, with CPython 3.14 Lab coverage [CITED]. Refusals include `python_abi_mismatch`, `python_identity_mismatch` and `artifact_drift`. Full installed exact-pair and hosted REL27 qualification are absent. |

## Bounded runs over MCP

`coordinator.py::TransportCoordinator._probe_mcp_run` checks host, runtime and tool-map identity. `protocol.py::negotiated_run` checks revision, schema and native policy. `coordinator.py::TransportCoordinator.enable_mcp_run` publishes `standpoint_run` and `result.run` together on dynamic MCP Profile D. RN1 keeps both on matched startup failure (`available=false`, remedy, pre-dispatch `REFUSED`) and withdraws them on mismatch. Modes are `execute` and `rejoin` with MCP cancellation. [Run operations](docs/RUNBOOK.md#run-a-bounded-plan) · [Run schema](contracts/standpoint-run-v1.schema.json)

| Component | Owning implementation | Evidence and limits |
|---|---|---|
| Execute, cancel and rejoin | `coordinator.py::TransportCoordinator._dispatch_run` binds an opaque context and retained frame. `coordinator.py::TransportCoordinator._run_native` checks custody, cancels and rejoins. `src/ipc.rs::pinned_run_capabilities` probes the authenticated branch. | R13/AUDR13 cover sealed bodies and priority cancel. R14/AUDR14 cover discovery withdrawal, stale grants and lost reply. R14 installed Browser `93f4476` `PASSED` with matching Chrome readback, `verified_prefix=3`, `dispatch_count=[1,1,0]`, `run_body_changed` and `CLOSED` with `owned_objects_absent=true` [CITED]. Missing or foreign rejoin keys refuse `unknown_run`. |
| GUI route admission | `src/ipc.rs::run_policy` advertises `atspi`, `cdp` and `visual`. `src/run_protocol.rs::admit` binds route, locator, expectation and deadlines. Semantic ID/relation uses state or CDP document proof for click/key and value for type. Visual point/match uses region proof. `src/ipc.rs::run_capabilities` publishes `cdp_steps`, mirrored by `tools/tool_map.py::run_capability_fixture`. | R01/AUDR01 cover schema/native parity. ISS75 checks offers, `activation_min_room_ms` and zero-dispatch refusals. CDP activation click/Enter with state proof send once and end `UNPROVED`. Document proof settles verified navigation. Unoffered/select targets give `unsupported_capability`. Editable click/non-Enter with document proof gives `unsupported_expectation`. Control characters except LF in `type` give `invalid_text`. |
| Grounding and GUI execution | `src/run_executor.rs::RunJob::execute` queues and grounds. `src/run_grounding.rs::Template::find` matches live bytes and `src/run_ax.rs::Reader::read` binds AT-SPI. `src/cdp.rs::ProfilePort::run_edit_on` and `src/run_executor.rs::Delivery::browser_transition` own edit/document proof. `src/authority.rs::StagedRasterClick` binds hover. `src/run_grounding.rs::Grounding::committed` advances the baseline. | ISS75 covers CDP edit/navigation. ISS77 covers AT-SPI type/Return and LF refusal. MU5 raster clicks with ACK and missing click-bound CDP readback end `UNPROVED`/`region_change_unproved`, successors `NOT_ATTEMPTED`. R11 mixed continuation settles with bound readback. WB1 rebinds the native edit. The live Run replacement stops `UNPROVED` after one dispatch [CITED]. GT1 Calculator settled 80/80 steps in 20/20 fixture runs [CITED]. Installed route matrix is absent. |
| Durable prefix and reactor | `src/run_journal.rs::Ledger::admit_run` claims plan/scope. `src/run_journal.rs::Run::step` syncs terminal proof before advancing. `src/run_journal.rs::Run::step_with_next` joins eligible terminal and exact next intent. `src/run_reactor.rs::Owner::queue` serializes writers and `src/run_reactor.rs::PendingInput::send` rechecks authority. | R04/R05/AUDR05 cover partial prefix, missing terminal, cancel and uncertain writes. HV006 refuses excess callers. AUDHV007/R18 cover legacy replay, reservation, paired sync and `run_fenced`. R20's `src/run_executor.rs::RunJob::check_predecessor` requires a scoped completed predecessor with the verified prefix and released custody. Native serial refuses `chain`. |
| Reviewed templates and triggers | `src/run_skills.rs::Review::open` verifies a [signed skill template](contracts/standpoint-run-skill-v1.schema.json). `src/run_skills.rs::Review::qualify` verifies signed qualification evidence. `src/run_executor.rs::RunJob::execute_skill` checks live holder/scope and replays the expansion. PK1's test-only `src/run_executor.rs::standing::Gate` reserves uses durably and fences revocation. | R19 private signed B2 fixtures prove select/handled-submit with a same-target wait and DOM/pixel readback. Changed rejoin inputs yield `run_body_changed`. Public `protocol.py::validate_run` refuses `skill`, `chain`, `settlement` and `max_in_flight`. PK1 is off in release. Production consent and installed MCP skill proof are absent. |
| Prepared serial plans | `coordinator.py::TransportCoordinator._project_run_routes` lists eligible prepared QEMU sessions in `result.run.serial_sessions` with `min_room_ms.serial`. `src/ipc.rs::SerialSession::status` checks custody, `src/run_serial.rs::Serial::snapshot` binds the grant, and `src/ipc.rs::SerialSession::execute` drives nonce proof/rejoin. `src/ipc.rs::commit_serial_refusal` journals zero-dispatch refusals and `src/run_serial.rs::Serial::close` checks guest and PTY removal. | R15/AUDGR15/AUDHV006 cover invalid proof, `queue_overflow`, uncertainty and teardown. Paired R17 covers 11/11 serial route cases and 2/2 pinned KVM cases with `SETTLED` poweroff and absent guest/PTY [CITED]. AUDR17 adds churn and descendant cleanup. Proof of installed exact-pair KVM and matched timings is absent. |
| Passive profiles and hover canaries | `src/run_executor.rs::Report::record_shadow` records V1 votes. `src/cdp.rs::h1`/`src/cdp.rs::c1` probe hover/latch. `src/authority.rs::canvas`/`src/x11.rs::canvas` calibrate H3. Test-only `src/run_executor.rs::H0Scope` and `src/run_executor.rs::rest_ack` bind rest press. `src/run_executor.rs::OverlapScheduler` and `src/run_journal.rs::overlap` own PS1. PV1 joins `src/cdp.rs::ClickFeedback::evidence` and `src/authority.rs::program_click_feedback` via `coordinator.py::SessionActor._legacy_shadow`. | PH0 checks motion-free press/release, guarded hover fallback and lane retirement. PH2 waits for predecessor terminal after test-only motion. PH3/AUDPH3 check local paint/fallback. SH0/AUDSH0 join oracle, trace and custody. PH1/PC1 default off, PG1 settlement off. PV1's `standpoint.legacy.shadow/v1` is private, default-off and passive. Fixtures cover paint, AT-SPI, hover-only changes and replay. Live promotion and matched timing are absent. |
| Lab timing and E2E comparisons | Lab R16 joins identity, A/A and AB/BA, step readback and custody. E2E1/AUDE2E1/E2E2 compare scripted, proposal and Run routes. | E2E4 installed `0.0.19` Calculator CLI `PASSED` 4/4 per arm [CITED]. Grouped B2 `SKIPPED` [CITED]. BT2 private source replay `SETTLED` 7/7 with readback and `CLOSED` [CITED]. E2E5 installed `0.0.24` scripted/single passed web journey, tabs and Writer, Nautilus `FAILED`, grouped visible input `SKIPPED` [CITED]. Human time, signed-in effects and matched throughput are absent. |

## Edges

- [Control](contracts/control-v2.schema.json), [launch](contracts/launch-v1.schema.json), [observation](contracts/observation-v1.schema.json), [decision](contracts/decision-v1.schema.json) and [live wire](contracts/wire.py) define request, frame and effect boundaries. `coordinator.py::SessionActor.dispatch` and `control.py::RequestStore.claim_observation` bind live claims.
- Program input crosses `computer_use.py::exchange_proposal`, `bindings/src/lib.rs::Client::proposal` and `src/authority.rs::Job::run` to `effects.py::verification_result`. Browser input crosses `bindings/src/lib.rs::Session::browser_input` and `src/authority.rs::Binding::browser_input`.
- Runtime identity binds manifest, interpreter, dependencies, extension and host. [Install digests](docs/AGENT_INSTALL.md#bootstrap-once) · [Lab pin](docs/RUNBOOK.md#release-qualification)

## Findings

Task-free MCP echoes `pace`/`risk_ceiling` and omits the human-return viewer. Generic private Chrome can lack owned input. Unknown delivery fences input. Clipboard actions are deferred. Installed concurrent-display and exact-pair proof is absent.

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
