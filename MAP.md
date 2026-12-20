# Standpoint truth map

REL36 `lab.lock` pins `a5fd49fe104a6bbd3801da406a7d1ab9a083dd21` [MEASURED]. Later Lab receipt `86e0d58` records an aarch64 wheel/RECORD and extracted-wheel MCP at Product `f1f7736` [CITED]. Installed exact-pair, hosted x86_64 and matched timing are absent. [Release](CHANGELOG.md#0036--2026-12-18)

## Promises

Bare Python paths use `standpoint/`.

| Surface | Owning implementation | Evidence and limits |
|---|---|---|
| MCP dispatch, capabilities and remedies | `protocol.py::OperationRegistry._normalize` validates fields. `coordinator.py::TransportCoordinator._dispatch` binds requests and `coordinator.py::TransportCoordinator._capabilities` reports lanes. `mcp.py::_bound_proposal` and `control.py::BoundControl._propose` recheck authority. `control.py::project_reply_remedy` maps refusals. | GTCX/CAPREMEDY/ISS35/AUDISS35/HV010 refusals. MU10 proves zero claims/dispatches for invalid fields [CITED]. HV021 `src/lib.rs::Fault::wire`, HV043 lease rechecks (Lab `fd9ecc1`), HV053 typed IDs/remedies (`00a0d3d`) [CITED]. |
| Host calibration | `src/lib.rs::budget::Calibration::from_load` scales budgets. `control.py::_host_calibration` validates doctor/capabilities. | MU21 `raw_max_ratio`, `saturated`, `uncalibrated` and null diagnostics (Lab `63b8a4d` [CITED]). Installed and live x86_64 proof absent. |
| MCP reply timing | `mcp.py::_tool_reply`, `mcp.py::_native_reply_spans` and `mcp.py::_timing_buckets` account through encoding. `mcp.py::_dispatch_components` separates Browser hover and Program full-frame OCR. Mark scan/crop labels count as `marks`. `mcp.py::_native_window` omits proposal `pointer_park`. Run parking stays in native `cdp`. | PERF3 plants delay. TIM1 samples an install. TIM2/TIM3 join install, wheel, runtime, native build and MCP revision. D54TIM1 isolates successor projection. MU24/HV040/HV045 attribution (Lab `d42a6ee`, `fa681b3`, `b15b8c4` [CITED]). Timing-v1 preserved. REL36 timing absent. [Timing](docs/RUNBOOK.md#mcp-reply-timing) |
| Program and Browser discovery | `discovery.py::ProgramInventory.list` and `discovery.py::BrowserInventory.list` bind cursors. `src/environment.rs::program_roots` and `bindings/src/lib.rs::browser_profile_metadata` find entries. | Installed gedit `fda5f98` and Chrome `089650b` [CITED]. GAMES1 launch/replacement. Live pagination unproved. |
| Exact visual text by receiver | `observation.py::public_observation` offers `exact-text-single-line`/`exact-text-multiline`. `src/authority.rs::Binding::program_editable` reads AT-SPI focus. `src/cdp.rs::ProfilePort::insert_raster_text` binds DOM readback. | HV037 Chrome inputs/textareas, GTK and keymap-only Tk (Lab `6d57168` [CITED]). Installed proof absent. [Limits](docs/RUNBOOK.md#insert-exact-text) |
| Owned clipboard | `protocol.py::clipboard_action` routes Profile D copy/paste including Ctrl+C/V. `observation.py::public_observation` offers private clipboard effects. `src/authority.rs::Visual::execute_grounded` and `src/cdp.rs::ProfilePort::deliver_input` join readback. | HV038 exact replacement/caret, X11 vacancy and isolation (Lab `3dcf8ca` [CITED]). Reverted paste `UNPROVED` preserves copy. Installed proof absent. [Clipboard](docs/RUNBOOK.md#copy-and-paste-in-an-owned-session) |
| Session open and display custody | `coordinator.py::SessionActor.open` binds custody and `coordinator.py::_launch_recovery` maps remedies. `session.py::_reserve_display` checks sockets. `src/environment.rs::Owned::open_program` and `src/environment.rs::Owned::open_owned_browser` share `src/authority.rs::with_open_budget`. `src/environment.rs::Owned::blocks_display` fences reuse. `src/authority.rs::WatchedWindows::start_program` enrolls windows. | HV019/HV011 failure/HOLD, AUDISS39/HV012/AUDHV012/HV013 rollback/deadlines, MU18 live Tk sibling focus and unsent `drawable_obscured` (Lab `be56919` [CITED]). Live cutoff unproved. |
| Fresh Chrome on GPU-less x86_64 | `src/profile.rs::fresh_renderer_policy` uses `src/profile.rs::swiftshader_bundle` to qualify SwiftShader. `src/cdp.rs::software_renderer_args` applies it for eligible fresh X11, falls back to `--disable-gpu` and preserves explicit switches. `src/cdp.rs::ProfilePort::pipe` isolates GPU stderr. | X86G hosted `f78cf6e` joins renderer, hover and `main`. X86C covers pre-hover ACK failure. Published v0.0.35 x86_64 assets are historical [CITED]. Hosted REL36 and matched renderer timing absent. |
| Close, EOF and human return | `coordinator.py::SessionActor.request_close` binds context. `src/environment.rs::Owned::close_owned` and `src/environment.rs::Owned::census_escapes` drain groups. `src/environment.rs::Group::close_with_term_grace` gives notified Chrome's leader priority. `coordinator.py::_browser_close_summary` and `coordinator.py::_program_close_summary` report phases. `coordinator.py::TransportCoordinator._shutdown` fences EOF. `coordinator.py::SessionActor.resume` renews authority. | ISS29/AUDISS29/CL1 `graceful`/`group_drain`. MU11/MU30 `src/environment.rs::wait_idle`. MU34 aarch64 leader/helper grace and TERM-resistant reap (Lab `e8d6992`). HV002/AUDHV002/D60MCP/HV023 EOF, replay and `CLEANUP_UNPROVED`. HV025 handback (`60989d1`) [CITED]. Installed #89, handback and matched close timing absent. [Phases](docs/RUNBOOK.md#browser-and-program-sessions) |
| Observation, raster and OCR | `src/cdp.rs::ProfilePort::first_paint_pending`, `src/authority.rs::Binding::capture` and `coordinator.py::SessionActor._await_visual` bound paint retries. `observation.py::_ocr`/`observation.py::_join_ocr_blocks` join same-frame text with `src/vision.rs::Raster::marks`. `coordinator.py::TransportCoordinator._finish_context` strips nested bindings. `observation.py::CompactTargetPages` and `coordinator.py::SessionActor._observe_target_page` bind cursors to frame/lease. | ISS71/MU2/MU12/MU32 `visual_unpainted` (`eaa8b00`). I9/AUDISS41/MU9/MU19 OCR geometry. MU3/HV013/HV022 offer revocation. HV047 recovers retained targets, stale/foreign cursors `STALE_FRAME` (`7c66245`). HV054 recovers crowded-out marks via observe/paging and refuses omitted marks unsent (`7d6ce77`) [CITED]. Installed paging, MU32 x86_64 and Spanish OCR accuracy absent. |
| OCR caches and label limits | `src/vision.rs::Ocr::label_crops` reuses exact RGB crops by geometry/scope/mode and rebuilds IDs. `src/vision.rs::Crop::block_cache_key` binds whole-frame reuse to pixels, identity, extent, scale and OCR dependencies. `observation.py::_label_retained_marks` reports `ocr_label_limit:cap=<N>,skipped=<M>`. | HV048 crop invalidations/cold parity (`a3b3bd3`). HV049 full-frame hit without OCR spawn, invalidations and partial-crop bypass (`d64352f`). HV045 label counts (`b15b8c4`) [CITED]. Wall-time gain absent. |
| Program semantic actions and visual readiness | `src/environment.rs::publish_accessibility_bus` exposes private AT-SPI. `src/atspi.rs::ProgramReader::probe` bounds walks. `observation.py::_program_tree_cut`/`observation.py::_program_coverage` report `ax_coverage`. `program.py::ProgramControls.control` and `src/atspi.rs::click_receiver` check completeness/extents. `program.py::_execute_edit`, `src/atspi.rs::Editable::proves_insert` and `coordinator.py::SessionActor._program_insert_effect` join edit readback. `src/authority.rs::ProgramEdit::joined_raster_input` binds raster custody. | MU37 `84058da`. HV035 `ax_viewport_unproved`/`ax_click_inventory_changed`, twins/moved receivers (`1e11443`). HV017/MU20 gedit Save As under `documents/` (`06e1762`). MU6/MU23 1,024-byte saves (`b186ed6`/`c908f0d`), missing readback `UNPROVED`. MU33 viewer retry (`a5a0d43`). Installed gedit `fda5f98` [CITED]. Installed large edits, Save As, Calc and semantic clicks absent. [Discussion #54] |
| Owned Browser actions | `coordinator.py::OwnedBrowser.execute`/`src/cdp.rs::ProfilePort::owned_input` bind document/hit/focus. `src/cdp.rs::ProfilePort::script_click_effect` checks change. `src/cdp.rs::ProfilePort::navigation_successor` and `coordinator.py::SessionActor._browser_settlement` bind the owned root document. `coordinator.py::_observe_failure` retains stages. | ISS78 hit-only `UNPROVED`. M10 caret blink `da27dfa`, GTC2 root commit `f26f462`, WB1 Wikipedia replacement/Enter [CITED]. HV020 lost/retired/stale targets unsent `STALE_FRAME`/`REFUSED` with `inspect_session`. MU17 downloads `download_unproved`/`not_sent` (`5b2b8ec`). Signed-in effects absent. [Discussion #54] |
| Browser single-select and submit | `observation.py::public_target` projects `targets[].select`. `src/cdp.rs::ProfilePort::select_input` uses exact label/value or navigation key. `src/cdp.rs::ProfilePort::handled_select_submit` witnesses trusted default-prevented submit. | BS1 readback/events, `browser_option_absent`, `browser_option_ambiguous`, `browser_option_disabled` and reverted values `UNPROVED`. ISS74 bounds. Run selects `unsupported_capability`. R19 reviewed native forms. |
| Browser tooltip, tabs and modal custody | `src/cdp.rs::ProfilePort::wait_for_tooltips`/`src/cdp.rs::ProfilePort::recheck_after_tooltip` park and recheck. `observation.py::compact_browser_tabs` projects tabs. `src/cdp.rs::Port::dialog_event` binds modals. | BT1/BT2 parking/deadline/cancel (`140a871`). Persistent overlap `REFUSED`/`browser_tooltip_overlap`, `not_sent` (WB1 `observe_then_retry_action`). AUDHV003 withholds ambiguous ACK. MU3 tab shortcuts. [Discussion #54] |
| Browser tab URL | `coordinator.py::OwnedBrowser.tab_command` and `src/cdp.rs::ProfilePort::dispatch_watched_tab_input` route `tab_url` for URL-form `type_visible`. | ISS45/AUDISS45 equal loader/root samples (`252ebe9`). HV018 HTTP/meta/script redirects (`2158ec2`), unproved successors `INPUT_UNCERTAIN` [CITED]. Original installed replay absent. [#45](https://github.com/oguirado/Standpoint/issues/45) · [D64-c2](https://github.com/oguirado/Standpoint/discussions/64#discussioncomment-20461158) · [Discussion #54] |
| Local documents and tab offers | `src/cdp.rs::LocalDocument::open` snapshots symlink-free HTML/text up to 64 KiB [MEASURED] for owned Chrome `file:///`. `src/cdp.rs::ProfilePort::owned_tab_input` rechecks focus/document and history ID/URL. | HV033 `4d37a0a` blank-tab reopen, URI hashes, wrong history/foreign focus/unoffered shortcut refusals [CITED]. Relative assets and installed proof absent. |
| Browser canvas clicks | `src/authority.rs::Visual::execute_grounded` needs click-bound proof. `src/authority.rs::ScopedBrowserPress::arm` samples the screen root before press and `src/authority.rs::ScopedBrowserPress::paint` checks prompt adjacent paint and stable perimeter. | ISS56/HV034 unbound clear/timer `UNPROVED` (`15149d0`/`d3a4170`). MU36 point paint (`617fde1`). MU38 offset marks at 2, 8 and 32 px and iframe clicks `SETTLED` in Lab (`a5fd49f` [CITED]). Timer, fade and outside paint controls stay `UNPROVED`/`region_change_unproved`. Installed proof absent. [#10](https://github.com/oguirado/Standpoint/issues/10) · [Discussion #54] |
| Browser click hover | `src/authority.rs::StagedRasterClick::wait` and `src/authority.rs::RasterProof::changed` compare hover-tail/pre-press crops. | AUDP9R/M56 inert delay/long fade `UNPROVED` (`c1d0032`/`4ae61ef`). External installed rerun absent. [#44](https://github.com/oguirado/Standpoint/issues/44) · [#56](https://github.com/oguirado/Standpoint/issues/56) · [Discussion #54] |
| Visual gestures and keys | `coordinator.py::SessionActor.propose`/`src/action.rs::Proposal::normalize_visual` bind actions. `src/authority.rs::Visual::execute_grounded` checks authority and `coordinator.py::SessionActor._raster_effect` projects proof. Program clicks need stable local paint or an attributable successor. | GEST1/DMOK GTK, Chrome, Calculator, terminal, Blender (`9401da2`/`ffbc608`), AUDISS11 revocation, `stale_target` unsent. MU36 Tk `617fde1`, HV016 `a46c462` rejects reflow/transients. MU38 short, wide, slow, two-frame and iframe Browser drags `SETTLED`. Unmapped drag `REFUSED`/`unsupported_button` unsent (`a5fd49f` [CITED]). Installed gestures/hosted HV005 absent. [Discussion #54] |
| Wait and recovery | `coordinator.py::SessionActor.verify`/`coordinator.py::SessionActor._rejoin` bind custody. `coordinator.py::_ProposalReady` and `coordinator.py::TransportCoordinator._draining_outcome` retain delivery. `control.py::RequestStore._lookup` binds claims. `mcp.py::_wait_proposal_reply` bounds cancellation. `coordinator.py::SessionActor.replay_status` rechecks view and unspent grant. | HV008/HV009/ISS40/D60MCP replay/retired context, HV024 VM uncertainty (`69aece8`). ISS58 pre-press `CANCELLED` replays `not_sent`, zero dispatch (`5b99b73`). Post-send keeps delivery. MU7 queued `-32000` or admitted terminal/pollable `ACCEPTED` (`4259257`). HV044 replay uses original deadline, stale/consumed `next_action=observe` (`7689e55`). Historical installed replay `fda5f98` [CITED]. Installed MU7 timing absent. [#58](https://github.com/oguirado/Standpoint/issues/58) · [Discussion #54] |
| Chrome profile and keyring | `src/profile.rs::Candidate::lease` holds idle root, `src/profile.rs::Candidate::copy_owned_to` preserves launch time and `src/environment.rs::Owned::secrets_route` scopes Secret Service. | Clone/churn/cleanup `51412fe`/`089650b` [CITED]. HV012 `profile_clone_timeout` and rollback. Installed legacy lease and signed-in effects unproved. |
| Prepared VM custody | `discovery.py::PreparedVmInventory` uses `prepared_vm.py::PreparedVmRegistry.list` (default `verified: false`). `prepared_vm.py::PreparedVmRegistry.reserve` rechecks pins/accelerator. | HV046 Lab `3852519c` listing/drift/KVM [CITED]. V1 fixtures cover `VM_PIN_MISMATCH`, foreign listeners and rollback. Installed boot, hosted x86 and live KVM HV046 absent. |
| Prepared serial VM | `prepared_vm.py::PreparedVmRegistry.reserve` holds PTY. `coordinator.py::SerialVmActor._observe` publishes `text_screen`. `prepared_vm.py::_SerialConsole.perform` feeds `coordinator.py::SerialVmActor._settle_serial`. | Firecracker admission, dual-reader refusal, replay, bad assets and cleanup fixtures. Adapted x86_64 QEMU `INPUT_UNCERTAIN`. Unregistered `VM_NOT_REGISTERED`. |
| Graphical VM and saved console | `mcp.py::EndpointControl.dispatch_mcp`/`src/ipc.rs::endpoint_dispatch` bind endpoint/run. `src/vm.rs::Viewer::deliver` needs guest ACK/digest. `cli.py::_endpoint_request` handles `endpoint-add --viewer-runtime`. `src/vm.rs::endpoint::Launch::prepare` pins viewer. | Replay, detach, `foreign_endpoint_binding` and `guest_effect_missing` fixtures. MU25 `viewer_runtime_pin_mismatch` and unpinned/prepared bindings (`d5eeb60` [CITED]). Installed guest effect and CLI absent. |
| CLI and resident | `cli.py::_serve_control` selects MCP/CLI. `control.py::BoundControl._window` checks lease. `cli.py::_private_socket_path` relocates deep sockets. `cli.py::_try_reclaim_transport` checks owner and `coordinator.py::_TransportJournal`. | Historical install `fda5f98`, RN1 deep path, AUDHV001 startup, HV023 reap, HV051 `cli.py::main` refusals (`e31b82a`) [CITED]. Pending claims, live sockets and `INPUT_UNCERTAIN` retain custody. Installed HV023 absent. |
| [Existing receiver handoff](docs/RUNBOOK.md#hand-over-an-existing-selection) | `cli.py::_ReceiverGrant` binds `cli.py::_ReceiverAllocation`. `coordinator.py::_ReceiverActor` owns observations/proposals. `src/custody.rs::Receiver` checks seat/window/grant and `src/cdp.rs::LinkedTab` pins node/document. | HV026 linked Up/Down, X11/Chrome readback, duplicate titles and revoke/detach (`0293846` [CITED]). Signed-in qualification absent. |
| Native attachment and outcome readback | `cli.py::_run_attached` attaches. `bindings/src/grounding.rs::Preparation::decode_live` rechecks publication. `goal_readback.py::browser_readback`/`goal_readback.py::editor_readback` and `outcome.py::editor_evidence` bind readback. | Mock prepare/rejoin, post-close readback and `changed_ground_publication`. Installed attachment unproved. |
| Capture, peer and viewer identity | `src/authority.rs::Binding::sample_frame` samples X11. `src/ipc.rs::receive` checks extent/digest and `src/ipc.rs::authenticate_with` pins peers. `src/bin/standpoint-viewer.rs::qualify` checks paint. `measurement.py::movement_join` joins clocks. | Fixtures `invalid_frame_digest`, `foreign_endpoint`, covered paint and closed streams. Installed peer, paint and positive `useful_bytes` absent. |
| Install and release | `install/linux/install.sh` checks wheels. `install/linux/wheel_backend.py::pin_offline_release` preserves digests on CPython re-pin. `install/linux/release.py::manifest` and `runtime_identity.py::admit_native_runtime` bind ABI. `.github/standpoint_smoke.py::browser_case` checks effect/custody. | X26/X27/MU22 private copy, abi3/refusal order (`03034d3`). MU31 changelog `1d30d4e`, MU29 `src/environment.rs::with_launch_stderr` `f9d04b8`, MU35 `tools/tool_map.py::validate_map` archived receipts (`bf992f0`) [CITED]. |

## Bounded runs over MCP

Dynamic Profile D pairs `standpoint_run` and `result.run` via `coordinator.py::TransportCoordinator.enable_mcp_run`. `coordinator.py::TransportCoordinator._probe_mcp_run` and `protocol.py::negotiated_run` check host/build/map/schema/native policy. RN1 keeps both on matched startup failure (`available=false`, remedy, unsent `REFUSED`) and withdraws both on mismatch. [Run operations](docs/RUNBOOK.md#run-a-bounded-plan) · [Run schema](contracts/standpoint-run-v1.schema.json)

| Component | Owning implementation | Evidence and limits |
|---|---|---|
| Execute, cancel and rejoin | `coordinator.py::TransportCoordinator._dispatch_run` binds context/frame. `coordinator.py::TransportCoordinator._run_native` checks custody/cancel/rejoin. `src/ipc.rs::pinned_run_capabilities` probes Run. | R13/AUDR13 sealed bodies/cancel, R14/AUDR14 withdrawal/stale grants/lost replies. Historical installed Browser `93f4476` `PASSED`, Chrome readback, `verified_prefix=3`, `dispatch_count=[1,1,0]`, `run_body_changed`, `CLOSED` and `owned_objects_absent=true` [CITED]. Foreign/missing rejoin `unknown_run`. |
| GUI route admission | `src/ipc.rs::run_policy` advertises `atspi`, `cdp` and `visual`. `src/run_protocol.rs::admit` binds route/locator/proof/deadline. `src/ipc.rs::run_capabilities` publishes `cdp_steps`, mirrored in `tools/tool_map.py::run_capability_fixture`. | R01/AUDR01 parity, ISS75 offers and `activation_min_room_ms`. CDP activation click/Enter with state proof sends once and stays `UNPROVED`. Document proof needs navigation. MU27 Lab editable click/type settle. Unoffered/select `unsupported_capability`, covered `stale_browser_target`, editable click/non-Enter document proof `unsupported_expectation`. |
| Grounding and GUI execution | `src/run_executor.rs::RunJob::execute` uses `src/run_grounding.rs::Template::find`/`src/run_ax.rs::Reader::read`. `src/cdp.rs::current_control`/`src/cdp.rs::ProfilePort::run_edit_on` qualify controls. `src/authority.rs::StagedRasterClick`/`src/run_grounding.rs::Grounding::committed` bind hover/baseline. `src/run_grounding.rs::BrowserRegion::paint` checks point paint. | MU28 editable/rebind `COMPLETED`, ambiguity unsent, relabel `UNPROVED` (`ab2801f`). ISS75 CDP, ISS77 AT-SPI/LF, R11 mixed, GT1 Calculator, MU16 `unproved_browser_popup`. Lab MU13 tile repaint (`129c861`), MU36 dependent canvas (`617fde1`), MU38 three-click canvas `COMPLETED` (`a5fd49f`). Wrong tile/hover/no-op and MU5 inert `UNPROVED` (`3cbd5e9`), suffix `NOT_ATTEMPTED` [CITED]. Installed route matrix absent. [Discussion #54] |
| Durable prefix and reactor | `src/run_journal.rs::Ledger::admit_run` claims scope. `src/run_journal.rs::Run::step_with_next` joins proof to intent. `src/run_reactor.rs::Owner::queue` serializes writers and `src/run_reactor.rs::PendingInput::send` rechecks authority. | R04/R05/AUDR05/HV006/AUDHV007/R18 prefix/cancel/fences. R20 `src/run_executor.rs::RunJob::check_predecessor` requires completion/release. HV041 private `standpoint.run.join/v1`, shared `effective_return` unknown (`b35872b`). HV042 `src/run_reactor.rs::StepWindow::prepare_input` needs 4,000 ms initially, 3,500 ms for qualified focus rechecks [CITED]. Below floor unsent, overrun `INPUT_UNCERTAIN` (`a55630f`). Installed MCP/hosted x86_64 HV042 absent. |
| Reviewed templates and triggers | `src/run_skills.rs::Review::open` verifies [signatures](contracts/standpoint-run-skill-v1.schema.json) and `src/run_skills.rs::Review::qualify` checks evidence. `src/run_executor.rs::RunJob::execute_skill` checks scope. Test-only PK1 `src/run_executor.rs::standing::Gate` fences revocation. | R19 private signed B2 select/submit/wait/DOM-pixel proof [CITED]. Changed rejoin `run_body_changed`. Public `protocol.py::validate_run` refuses `skill`, `chain`, `settlement` and `max_in_flight`. Native serial refuses `chain`. Production consent and installed MCP skill proof absent. |
| Prepared serial plans | `coordinator.py::TransportCoordinator._project_run_routes` lists eligible QEMU in `result.run.serial_sessions` with `min_room_ms.serial`. `src/ipc.rs::SerialSession::status`/`src/run_serial.rs::Serial::snapshot` bind custody. `src/ipc.rs::SerialSession::execute` drives nonce proof/rejoin. `src/run_serial.rs::Serial::close` checks removal. | R15/AUDGR15/AUDHV006 bad proof, `queue_overflow`, uncertainty and teardown. R17 Lab 11/11 serial, 2/2 pinned KVM, `SETTLED` poweroff and absent guest/PTY [CITED]. AUDR17 churn. Installed exact-pair KVM and matched timing absent. |
| Passive profiles and hover canaries | `src/run_executor.rs::Report::record_shadow` records votes. `src/cdp.rs::h1`/`src/cdp.rs::c1` probe hover/latch. Test-only `src/x11.rs::canvas`, `src/run_executor.rs::H0Scope` and `src/run_executor.rs::OverlapScheduler` cover local paint, rest press and overlap. `coordinator.py::SessionActor._legacy_shadow` joins PV1. | PH0 motion-free press/fallback, PH2 predecessor terminal, PH3/AUDPH3 local paint, SH0/AUDSH0 oracle/trace/custody. PH1/PC1 default off, PG1 settlement off. PV1 `standpoint.legacy.shadow/v1` is private, passive and default-off. Release promotion and matched timing absent. |
| Lab timing and E2E comparisons | R16 Lab `dc7e60c` joins identity, A/A, AB/BA, effect/custody. HV041 private joins. E2E1/AUDE2E1/E2E2 `323c17a` compare scripted/proposal/Run. Verified rates require independent readback. Product-only OCR supplies observation labels. | E2E4 `27cee68` installed v0.0.19 Calculator `PASSED` 4/4 per arm, B2 `SKIPPED`. BT2 source `SETTLED` 7/7, `CLOSED`. E2E5 `17444bb` v0.0.24 web/tabs and Writer `PASSED`, Nautilus `FAILED`/`INPUT_UNCERTAIN`, `CLOSED`, B2 `SKIPPED`. MU26 `260e4bf` absent/false chain `NOT_APPLICABLE`, malformed `FAILED`. Muse v0.0.23 visual audit 0/71 `SETTLED`, 1/5 hover losses [CITED]. Rates apply to their cells and windows. Branch smoke does not certify release speed. Installed Run rates and version A/B are absent. Human time, signed-in effects and matched REL36 throughput absent. [#85](https://github.com/oguirado/Standpoint/issues/85) · [Discussion #54] |

[Discussion #54]: https://github.com/oguirado/Standpoint/discussions/54

## Edges

[Control](contracts/control-v2.schema.json), [launch](contracts/launch-v1.schema.json), [observation](contracts/observation-v1.schema.json), [decision](contracts/decision-v1.schema.json) and [live wire](contracts/wire.py) define request, frame and effect boundaries. `control.py::RequestStore.claim_observation` binds claims.

Program input crosses `computer_use.py::exchange_proposal`, `bindings/src/lib.rs::Client::proposal` and `src/authority.rs::Job::run`. Browser input crosses `bindings/src/lib.rs::Session::browser_input` and `src/authority.rs::Binding::browser_input`. `effects.py::verification_result` projects proof.

Profile D binds a minimal `action` to opaque `context`. `ready_include` and `successor_include` shape `result.observation` (`NestedObservation`). [Proposal and verification examples](docs/RUNBOOK.md#browser-and-program-sessions)

## Findings

Task-free MCP echoes `pace`/`risk_ceiling` and defaults to `--viewer none`. Resume and observe after viewer Return. Interrupted handback can give `NO_LEASE`. Generic Chrome can lack owned input. Wayland gives `wayland_unsupported`. Unknown delivery fences input. Installed display concurrency unproved. [Tool map](contracts/tool-map.v1.json)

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
