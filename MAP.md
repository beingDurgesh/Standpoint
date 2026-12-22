# Standpoint truth map

REL37 `lab.lock` pins `7d4272136b1bbc48014d7096161c6229fd7d84c4` [MEASURED]. Lab receipt `d3d4fcf` records an aarch64 wheel/RECORD and extracted-wheel MCP at Product `e8b622d` [CITED]. Installed exact-pair, hosted x86_64 and matched timing absent. [Release](CHANGELOG.md#0037--2026-12-20)

## Promises

Bare Python paths use `standpoint/`.

| Surface | Owning implementation | Evidence and limits |
|---|---|---|
| MCP dispatch, capabilities and remedies | Validation `protocol.py::OperationRegistry._normalize`, dispatch `coordinator.py::TransportCoordinator._dispatch`, lanes `coordinator.py::TransportCoordinator._capabilities`, authority `mcp.py::_bound_proposal` and `control.py::BoundControl._propose`, remedies `control.py::project_reply_remedy`. | GTCX/CAPREMEDY/ISS35/AUDISS35/HV010 refusals. MU10 proves zero claims/dispatches for invalid fields [CITED]. HV021 `src/lib.rs::Fault::wire`, HV043 lease rechecks (Lab `fd9ecc1`), HV053 typed IDs/remedies (`00a0d3d`) [CITED]. |
| Host calibration | `src/lib.rs::budget::Calibration::from_load` scales budgets. `control.py::_host_calibration` validates doctor/capabilities. | MU21 `raw_max_ratio`, `saturated`, `uncalibrated` and null diagnostics (Lab `63b8a4d` [CITED]). Installed and live x86_64 proof absent. |
| MCP reply timing | Encoding spans `mcp.py::_tool_reply`, `mcp.py::_native_reply_spans`, `mcp.py::_timing_buckets`. `mcp.py::_dispatch_components` splits Browser hover and Program full-frame OCR. Scans/crop labels are `marks`. `mcp.py::_native_window` omits proposal `pointer_park`. Run parking in native `cdp`. | PERF3 plants delay. TIM1 samples an install. TIM2/TIM3 join install, wheel, runtime, native build, MCP revision. D54TIM1 isolates successor projection. MU24/HV040/HV045 attribution (Lab `d42a6ee`, `fa681b3`, `b15b8c4` [CITED]). Timing-v1 preserved. REL37 timing absent. [Timing](docs/RUNBOOK.md#mcp-reply-timing) |
| Program/Browser discovery | Cursors `discovery.py::ProgramInventory.list` and `discovery.py::BrowserInventory.list`. Entries `src/environment.rs::program_roots` and `bindings/src/lib.rs::browser_profile_metadata`. | Installed gedit `fda5f98` and Chrome `089650b` [CITED]. GAMES1 launch/replacement. Live pagination unproved. |
| Exact visual text by receiver | `observation.py::public_observation` offers `exact-text-single-line`/`exact-text-multiline`. AT-SPI focus `src/authority.rs::Binding::program_editable`, DOM readback `src/cdp.rs::ProfilePort::insert_raster_text`. | HV037 Chrome inputs/textareas, GTK and keymap-only Tk (Lab `6d57168` [CITED]). Installed proof absent. [Limits](docs/RUNBOOK.md#insert-exact-text) |
| Owned clipboard | `protocol.py::clipboard_action` routes Profile D copy/paste including Ctrl+C/V. Offers `observation.py::public_observation`, readback `src/authority.rs::Visual::execute_grounded` and `src/cdp.rs::ProfilePort::deliver_input`. | HV038 exact replacement/caret, X11 vacancy and isolation (Lab `3dcf8ca` [CITED]). Reverted paste `UNPROVED` preserves copy. Installed proof absent. [Clipboard](docs/RUNBOOK.md#copy-and-paste-in-an-owned-session) |
| Session open and display custody | Custody `coordinator.py::SessionActor.open`, remedies `coordinator.py::_launch_recovery`, sockets `session.py::_reserve_display`. `src/environment.rs::Owned::open_program` and `src/environment.rs::Owned::open_owned_browser` share `src/authority.rs::with_open_budget`. Reuse fence `src/environment.rs::Owned::blocks_display`, window enrollment `src/authority.rs::WatchedWindows::start_program`. | HV019/HV011 failure/HOLD, AUDISS39/HV012/AUDHV012/HV013 rollback/deadlines, MU18 live Tk sibling focus and unsent `drawable_obscured` (Lab `be56919` [CITED]). Live cutoff unproved. |
| Fresh Chrome on GPU-less x86_64 | `src/profile.rs::fresh_renderer_policy` checks `src/profile.rs::swiftshader_bundle`. `src/cdp.rs::software_renderer_args` selects SwiftShader for eligible fresh X11, falls back to `--disable-gpu` and preserves explicit switches. GPU stderr isolation `src/cdp.rs::ProfilePort::pipe`. | X86G hosted `f78cf6e` joins renderer, hover and `main`. X86C pre-hover ACK failure. v0.0.36 x86_64 assets (historical) [CITED]. Hosted REL37, matched renderer timing absent. |
| Close, EOF and human return | Context `coordinator.py::SessionActor.request_close`, notify timing `src/environment.rs::Owned::finish_with_notification`. Group drain `src/environment.rs::Owned::close_owned`, `src/environment.rs::Owned::census_escapes`. Notified Chrome leader first via `src/environment.rs::Group::close_with_term_grace`. Phases `coordinator.py::_browser_close_summary`, `coordinator.py::_program_close_summary`. EOF `coordinator.py::TransportCoordinator._shutdown`, resume `coordinator.py::SessionActor.resume`. | ISS29/AUDISS29/CL1 `graceful`/`group_drain`, MU11/MU30 `src/environment.rs::wait_idle`, MU34 aarch64 leader/helper grace/reap (Lab `e8d6992`). FX29 proved `CLOSED` adds eligible `window_notify` (`elapsed_ns`, `sent`/`not_sent`). Skipped/malformed/unproved omitted (`6292a70`). HV002/AUDHV002/D60MCP/HV023 EOF, replay and `CLEANUP_UNPROVED`. HV025 handback (`60989d1`) [CITED]. Installed #89, handback and matched close timing absent. [Phases](docs/RUNBOOK.md#browser-and-program-sessions) |
| Observation, raster and OCR | `src/cdp.rs::ProfilePort::first_paint_pending`, `src/authority.rs::Binding::capture` and `coordinator.py::SessionActor._await_visual` bound paint retries. `observation.py::_ocr`/`observation.py::_join_ocr_blocks` join same-frame text with `src/vision.rs::Raster::marks`. `coordinator.py::TransportCoordinator._finish_context` strips nested bindings. `observation.py::CompactTargetPages` and `coordinator.py::SessionActor._observe_target_page` bind cursors to frame/lease. | ISS71/MU2/MU12/MU32 `visual_unpainted` (`eaa8b00`). I9/AUDISS41/MU9/MU19 OCR geometry. MU3/HV013/HV022 offer revocation. HV047 recovers retained targets, stale/foreign cursors `STALE_FRAME` (`7c66245`). HV054 recovers crowded-out marks via observe/paging and refuses omitted marks unsent (`7d6ce77`) [CITED]. Installed paging, MU32 x86_64 and Spanish OCR accuracy absent. |
| OCR caches and label limits | `src/vision.rs::Ocr::label_crops` reuses exact RGB crops by geometry/scope/mode and rebuilds IDs. `src/vision.rs::Crop::block_cache_key` binds whole-frame reuse to pixels, identity, extent, scale and OCR dependencies. `observation.py::_label_retained_marks` reports `ocr_label_limit:cap=<N>,skipped=<M>`. | HV048 crop invalidations/cold parity (`a3b3bd3`). HV049 full-frame hit without OCR spawn, invalidations and partial-crop bypass (`d64352f`). HV045 label counts (`b15b8c4`) [CITED]. Wall-time gain absent. |
| Program semantic actions and visual readiness | Private bus `src/environment.rs::publish_accessibility_bus`, bounded walks `src/atspi.rs::ProgramReader::probe`. `src/authority.rs::ProgramEdit::capture_probe` refreshes retained samples before capture. Coverage `observation.py::_program_tree_cut`/`observation.py::_program_coverage`, extents `program.py::ProgramControls.control`/`src/atspi.rs::click_receiver`, edit readback `program.py::_execute_edit`, `src/atspi.rs::Editable::proves_insert` and `coordinator.py::SessionActor._program_insert_effect`, raster custody `src/authority.rs::ProgramEdit::joined_raster_input`. | FX127 Lab gedit file/standalone reached `ax_readiness=ready`, verified save bytes and `CLOSED` with `owned_objects_absent=true`. Raced edits `pending`/`ax_editable_changed` without semantic offers, Tk `structure_unavailable` (`4790379`). MU37 private bus (`84058da`), HV035 `ax_viewport_unproved`/`ax_click_inventory_changed`, twins/moved receivers (`1e11443`), HV017/MU20 Save As (`06e1762`), MU6/MU23 large saves, absent readback `UNPROVED` (`b186ed6`/`c908f0d`), MU33 viewer retry (`a5a0d43`), historical installed gedit (`fda5f98`) [CITED]. Installed FX127 replay, large edits, Save As, Calc and semantic clicks absent. [Discussion #54] |
| Owned Browser actions | `coordinator.py::OwnedBrowser.execute`/`src/cdp.rs::ProfilePort::owned_input` bind document/hit/focus. `src/cdp.rs::ProfilePort::script_click_effect` checks change. `src/cdp.rs::ProfilePort::navigation_successor` and `coordinator.py::SessionActor._browser_settlement` bind the owned root document. `coordinator.py::_observe_failure` retains stages. | ISS78 hit-only `UNPROVED`. M10 caret blink `da27dfa`, GTC2 root commit `f26f462`, WB1 Wikipedia replacement/Enter [CITED]. HV020 lost/retired/stale targets unsent `STALE_FRAME`/`REFUSED` `inspect_session`. MU17 downloads `download_unproved`/`not_sent` (`5b2b8ec`). Signed-in effects absent. [Discussion #54] |
| Browser single-select and submit | `targets[].select` via `observation.py::public_target`. Exact label/value or navigation key `src/cdp.rs::ProfilePort::select_input`, trusted default-prevented submit `src/cdp.rs::ProfilePort::handled_select_submit`. | BS1 readback/events, `browser_option_absent`, `browser_option_ambiguous`, `browser_option_disabled` and reverted values `UNPROVED`. ISS74 bounds. Run selects `unsupported_capability`. R19 reviewed native forms. |
| Browser tooltip, tabs and modal custody | Park/recheck `src/cdp.rs::ProfilePort::wait_for_tooltips`/`src/cdp.rs::ProfilePort::recheck_after_tooltip`, tabs `observation.py::compact_browser_tabs`, modals `src/cdp.rs::Port::dialog_event`. | BT1/BT2 parking/deadline/cancel (`140a871`). Persistent overlap `REFUSED`/`browser_tooltip_overlap`, `not_sent` (WB1 `observe_then_retry_action`). AUDHV003 withholds ambiguous ACK. MU3 tab shortcuts. [Discussion #54] |
| Browser tab URL | `coordinator.py::OwnedBrowser.tab_command` and `src/cdp.rs::ProfilePort::dispatch_watched_tab_input` route `tab_url` for URL-form `type_visible`. | ISS45/AUDISS45 equal loader/root samples (`252ebe9`). HV018 HTTP/meta/script redirects (`2158ec2`), unproved successors `INPUT_UNCERTAIN` [CITED]. Original installed replay absent. [#45](https://github.com/oguirado/Standpoint/issues/45) · [D64-c2](https://github.com/oguirado/Standpoint/discussions/64#discussioncomment-20461158) [Discussion #54] |
| Local documents and tab offers | `src/cdp.rs::LocalDocument::open` snapshots symlink-free HTML/text up to 64 KiB [MEASURED] for owned `file:///`. `src/cdp.rs::ProfilePort::owned_tab_input` rechecks focus/document and history ID/URL. | HV033 `4d37a0a` blank-tab reopen, URI hashes, wrong history/foreign focus/unoffered shortcut refusals [CITED]. Relative assets and installed proof absent. |
| Browser page text | `include: ["text"]` on observe. `coordinator.py::SessionActor._observe_text` reads against the live view and holds the digest of the reading. `src/cdp.rs::page_wait::ProfilePort::container_text` proves the document, takes the pane's rendered text in one turn and cuts the page. | TEXT1 Lab 100 KB of Spanish text, code and lists byte for byte, and the digest of a `text_stable` match. Growth and equal-length edits `text_changed`. Old, unissued and removed containers `STALE_FRAME`. Credential and invisible editors `sensitive_text`. Shadow roots, frames, field values and installed proof absent. |
| Browser canvas clicks | `src/authority.rs::Visual::execute_grounded` needs click-bound proof. `src/authority.rs::ScopedBrowserPress::arm` samples the screen root before press and `src/authority.rs::ScopedBrowserPress::paint` checks prompt adjacent paint and stable perimeter. | ISS56/HV034 unbound clear/timer `UNPROVED` (`15149d0`/`d3a4170`). MU36 point paint (`617fde1`). MU38 offset marks at 2, 8 and 32 px and iframe clicks `SETTLED` in Lab (`a5fd49f` [CITED]). Timer, fade and outside paint controls stay `UNPROVED`/`region_change_unproved`. Installed proof absent. [#10](https://github.com/oguirado/Standpoint/issues/10) [Discussion #54] |
| Browser click hover | `src/authority.rs::StagedRasterClick::wait` and `src/authority.rs::RasterProof::changed` compare hover-tail/pre-press crops. | AUDP9R/M56 inert delay/long fade `UNPROVED` (`c1d0032`/`4ae61ef`). External installed rerun absent. [#44](https://github.com/oguirado/Standpoint/issues/44) · [#56](https://github.com/oguirado/Standpoint/issues/56) [Discussion #54] |
| Visual gestures and keys | Actions `coordinator.py::SessionActor.propose`/`src/action.rs::Proposal::normalize_visual`, authority `src/authority.rs::Visual::execute_grounded`, proof `coordinator.py::SessionActor._raster_effect`. Program clicks need stable local paint or an attributable successor. | GEST1/DMOK GTK, Chrome, Calculator, terminal, Blender (`9401da2`/`ffbc608`), AUDISS11 revocation, `stale_target` unsent. MU36 Tk `617fde1`, HV016 `a46c462` rejects reflow/transients. MU38 short, wide, slow, two-frame and iframe Browser drags `SETTLED`. Unmapped drag `REFUSED`/`unsupported_button` unsent (`a5fd49f` [CITED]). Installed gestures/hosted HV005 absent. [Discussion #54] |
| Wait and recovery | Custody `coordinator.py::SessionActor.verify`/`coordinator.py::SessionActor._rejoin`, delivery `coordinator.py::_ProposalReady` and `coordinator.py::TransportCoordinator._draining_outcome`, claims `control.py::RequestStore._lookup`, cancellation `mcp.py::_wait_proposal_reply`, replay authority `coordinator.py::SessionActor.replay_status`. | HV008/HV009/ISS40/D60MCP replay/retired context, HV024 VM uncertainty (`69aece8`). ISS58 pre-press `CANCELLED` replays `not_sent`, zero dispatch (`5b99b73`). Post-send keeps delivery. MU7 queued `-32000` or admitted terminal/pollable `ACCEPTED` (`4259257`). HV044 replay uses original deadline, stale/consumed `next_action=observe` (`7689e55`). Installed replay `fda5f98` (historical) [CITED]. Installed MU7 timing absent. [#58](https://github.com/oguirado/Standpoint/issues/58) [Discussion #54] |
| Chrome profile and keyring | `src/profile.rs::Candidate::lease` holds idle root, `src/profile.rs::Candidate::copy_owned_to` preserves launch time and Secret Service `src/environment.rs::Owned::secrets_route`. | Clone/churn/cleanup `51412fe`/`089650b` [CITED]. HV012 `profile_clone_timeout` and rollback. Installed legacy lease and signed-in effects unproved. |
| Persistent Browser profiles | Store, name and owner checks `src/profile.rs::persistent_store`, lease `src/profile.rs::Persistent::open`, Chrome lock recovery `src/profile.rs::PersistentOwner::settle`, launch `src/environment.rs::Owned::open_persistent_browser`, exit wait `src/environment.rs::Owned::await_persistent_exit`. Path `coordinator.py::persistent_store`, list/delete `cli.py::_persistent_request`. | PROF1 Lab loopback site with a rotating single-use token: signed in through ten close/open cycles and after killed client, resident and browser. Second session, link, foreign owner, group-writable directory, path names and live or foreign Chrome locks refused. Clones lose the token. Signed-in public sites and installed proof absent. [Persistent profiles](docs/RUNBOOK.md#keep-sign-ins-in-a-persistent-profile) |
| Prepared VM custody | `discovery.py::PreparedVmInventory` uses `prepared_vm.py::PreparedVmRegistry.list` (default `verified: false`). `prepared_vm.py::PreparedVmRegistry.reserve` rechecks pins/accelerator. | HV046 Lab `3852519c` listing/drift/KVM [CITED]. V1 fixtures cover `VM_PIN_MISMATCH`, foreign listeners and rollback. Installed boot, hosted x86 and live KVM HV046 absent. |
| Prepared serial VM | PTY `prepared_vm.py::PreparedVmRegistry.reserve`, `text_screen` `coordinator.py::SerialVmActor._observe`, effects `prepared_vm.py::_SerialConsole.perform` → `coordinator.py::SerialVmActor._settle_serial`. | Firecracker admission, dual-reader refusal, replay, bad assets and cleanup fixtures. Adapted x86_64 QEMU `INPUT_UNCERTAIN`. Unregistered `VM_NOT_REGISTERED`. |
| Graphical VM and saved console | Endpoint/run `mcp.py::EndpointControl.dispatch_mcp`/`src/ipc.rs::endpoint_dispatch`, guest ACK/digest `src/vm.rs::Viewer::deliver`, CLI `endpoint-add --viewer-runtime` via `cli.py::_endpoint_request`, pin `src/vm.rs::endpoint::Launch::prepare`. | Replay, detach, `foreign_endpoint_binding` and `guest_effect_missing` fixtures. MU25 `viewer_runtime_pin_mismatch` and unpinned/prepared bindings (`d5eeb60` [CITED]). Installed guest effect and CLI absent. |
| CLI and resident | MCP/CLI `cli.py::_serve_control`, lease `control.py::BoundControl._window`, deep sockets `cli.py::_private_socket_path`, owner/journal `cli.py::_try_reclaim_transport` and `coordinator.py::_TransportJournal`. | Historical install `fda5f98`, RN1 deep path, AUDHV001 startup, HV023 reap, HV051 `cli.py::main` refusals (`e31b82a`) [CITED]. Pending claims, live sockets and `INPUT_UNCERTAIN` retain custody. Installed HV023 absent. |
| [Existing receiver handoff](docs/RUNBOOK.md#hand-over-an-existing-selection) | Allocation `cli.py::_ReceiverGrant`/`cli.py::_ReceiverAllocation`, observations/proposals `coordinator.py::_ReceiverActor`, seat/window/grant `src/custody.rs::Receiver`, node/document `src/cdp.rs::LinkedTab`. | HV026 linked Up/Down, X11/Chrome readback, duplicate titles and revoke/detach (`0293846` [CITED]). Signed-in qualification absent. |
| Native attachment and outcome readback | `cli.py::_run_attached` attaches. `bindings/src/grounding.rs::Preparation::decode_live` rechecks publication. Readback `goal_readback.py::browser_readback`/`goal_readback.py::editor_readback` and `outcome.py::editor_evidence`. | Mock prepare/rejoin, post-close readback and `changed_ground_publication`. Installed attachment unproved. |
| Capture, peer and viewer identity | X11 `src/authority.rs::Binding::sample_frame`, extent/digest `src/ipc.rs::receive`, peer `src/ipc.rs::authenticate_with`, paint `src/bin/standpoint-viewer.rs::qualify`, clocks `measurement.py::movement_join`. | Fixtures `invalid_frame_digest`, `foreign_endpoint`, covered paint and closed streams. Installed peer, paint and positive `useful_bytes` absent. |
| Install and release | Wheel checks `install/linux/install.sh`, CPython re-pin `install/linux/wheel_backend.py::pin_offline_release`, ABI `install/linux/release.py::manifest`/`runtime_identity.py::admit_native_runtime`, smoke proof `.github/standpoint_smoke.py::browser_case`. | X26/X27/MU22 private copy, abi3/refusal order (`03034d3`). MU31 release history (`1d30d4e`), RL2 Lab release archive (`7d42721`), MU29 `src/environment.rs::with_launch_stderr` (`f9d04b8`), MU35 `tools/tool_map.py::validate_map` archived receipts (`bf992f0`) [CITED]. |

## Bounded runs over MCP

Dynamic Profile D pairs `standpoint_run` and `result.run` via `coordinator.py::TransportCoordinator.enable_mcp_run`. `coordinator.py::TransportCoordinator._probe_mcp_run` and `protocol.py::negotiated_run` check host/build/map/schema/policy. RN1 keeps both on matched startup failure (`available=false`, remedy, unsent `REFUSED`) and withdraws both on mismatch. [Run operations](docs/RUNBOOK.md#run-a-bounded-plan) · [Run schema](contracts/standpoint-run-v1.schema.json)

| Component | Owning implementation | Evidence and limits |
|---|---|---|
| Execute, cancel and rejoin | Context/frame `coordinator.py::TransportCoordinator._dispatch_run`, custody/cancel/rejoin `coordinator.py::TransportCoordinator._run_native`, probe `src/ipc.rs::pinned_run_capabilities`. | R13/AUDR13 sealed bodies/cancel, R14/AUDR14 withdrawal/stale grants/lost replies. Installed Browser `93f4476` (historical) `PASSED`, Chrome readback, `verified_prefix=3`, `dispatch_count=[1,1,0]`, `run_body_changed`, `CLOSED`, `owned_objects_absent=true` [CITED]. Foreign/missing rejoin `unknown_run`. |
| GUI route admission | `atspi`/`cdp`/`visual` from `src/ipc.rs::run_policy`. `src/run_protocol.rs::admit` binds route/locator/proof/deadline. `Step::check` names the field. `cdp_steps` from `src/ipc.rs::run_capabilities` mirrors `tools/tool_map.py::run_capability_fixture`. | R01/AUDR01 parity, ISS75 offers and `activation_min_room_ms`. C11 same-grant retry. Document proof needs navigation. MU27 Lab editable click/type settle. Unoffered/select `unsupported_capability`, covered `stale_browser_target`, editable click/non-Enter document and activation state proof `unsupported_expectation`. |
| Page waits | `src/run_executor.rs::wait_page` and `src/cdp.rs::page_wait::unaccounted` serve `appears` and `text_stable`. The issued container and its baseline continue across unmet Runs. `matched` is in the receipt. | WAIT1 Lab stream, 20 s pause, redraws and a match between Runs `PASSED`. Old, outside and double matches, endless stream, lost pane and navigation stop with their own reason, `dispatch_count=0`. Closed shadow roots, frames and installed proof absent. |
| Grounding and GUI execution | `src/run_executor.rs::RunJob::execute` uses `src/run_grounding.rs::Template::find`/`src/run_ax.rs::Reader::read`. `src/cdp.rs::current_control`/`src/cdp.rs::ProfilePort::run_edit_on` qualify controls. `src/authority.rs::StagedRasterClick`/`src/run_grounding.rs::Grounding::committed` bind hover/baseline. `src/run_grounding.rs::BrowserRegion::paint` checks point paint. | MU28 editable/rebind `COMPLETED`, ambiguity unsent, relabel `UNPROVED` (`ab2801f`). ISS75 CDP, ISS77 AT-SPI/LF, R11 mixed, GT1 Calculator, MU16 `unproved_browser_popup`. Lab MU13 tile repaint (`129c861`), MU36 dependent canvas (`617fde1`), MU38 three-click canvas `COMPLETED` (`a5fd49f`). Wrong tile/hover/no-op and MU5 inert `UNPROVED` (`3cbd5e9`), suffix `NOT_ATTEMPTED` [CITED]. Installed route matrix absent. [Discussion #54] |
| Durable prefix and reactor | `src/run_journal.rs::Ledger::admit_run` claims scope. `src/run_journal.rs::Run::step_with_next` joins proof to intent. `src/run_reactor.rs::Owner::queue` serializes writers and `src/run_reactor.rs::PendingInput::send` rechecks authority. | R04/R05/AUDR05/HV006/AUDHV007/R18 prefix/cancel/fences. R20 `src/run_executor.rs::RunJob::check_predecessor` requires completion/release. HV041 private `standpoint.run.join/v1`, shared `effective_return` unknown (`b35872b`). HV042 `src/run_reactor.rs::StepWindow::prepare_input` needs 4,000 ms initially, 3,500 ms for qualified focus rechecks [CITED]. Below floor unsent, overrun `INPUT_UNCERTAIN` (`a55630f`). Installed MCP/hosted x86_64 HV042 absent. |
| Reviewed templates and triggers | `src/run_skills.rs::Review::open` verifies [signatures](contracts/standpoint-run-skill-v1.schema.json) and `src/run_skills.rs::Review::qualify` checks evidence. `src/run_executor.rs::RunJob::execute_skill` checks scope. Test-only PK1 `src/run_executor.rs::standing::Gate` fences revocation. | R19 private signed B2 select/submit/wait/DOM-pixel proof [CITED]. Changed rejoin `run_body_changed`. Public `protocol.py::validate_run` refuses `skill`, `chain`, `settlement` and `max_in_flight`. Native serial refuses `chain`. Production consent and installed MCP skill proof absent. |
| Prepared serial plans | `coordinator.py::TransportCoordinator._project_run_routes` lists eligible QEMU in `result.run.serial_sessions` with `min_room_ms.serial`. Custody `src/ipc.rs::SerialSession::status`/`src/run_serial.rs::Serial::snapshot`, nonce proof/rejoin `src/ipc.rs::SerialSession::execute`, removal `src/run_serial.rs::Serial::close`. | R15/AUDGR15/AUDHV006 bad proof, `queue_overflow`, uncertainty and teardown. R17 Lab 11/11 serial, 2/2 pinned KVM, `SETTLED` poweroff and absent guest/PTY [CITED]. AUDR17 churn. Installed exact-pair KVM and matched timing absent. |
| Passive profiles and hover canaries | `src/run_executor.rs::Report::record_shadow` records votes. `src/cdp.rs::h1`/`src/cdp.rs::c1` probe hover/latch. Test-only `src/x11.rs::canvas`, `src/run_executor.rs::H0Scope` and `src/run_executor.rs::OverlapScheduler` cover paint, rest press and overlap. `coordinator.py::SessionActor._legacy_shadow` records PV1. | PH0 motion-free press/fallback, PH2 predecessor terminal, PH3/AUDPH3 local paint, SH0/AUDSH0 oracle/trace/custody. PH1/PC1 default off, PG1 settlement off. PV1 `standpoint.legacy.shadow/v1` is private, passive and default-off. Public activation and matched timing absent. |
| Lab timing and E2E comparisons | R16 Lab `dc7e60c` joins identity, A/A, AB/BA, effect/custody. HV041 private joins. E2E1/AUDE2E1/E2E2 `323c17a` scripted/proposal/Run. Verified rates require independent readback. Product-only OCR supplies observation labels. | E2E4 `27cee68` installed v0.0.19 Calculator `PASSED` 4/4 per arm, B2 `SKIPPED`. BT2 source `SETTLED` 7/7, `CLOSED`. E2E5 `17444bb` v0.0.24 web/tabs and Writer `PASSED`, Nautilus `FAILED`/`INPUT_UNCERTAIN`, `CLOSED`, B2 `SKIPPED`. MU26 `260e4bf` absent/false chain `NOT_APPLICABLE`, malformed `FAILED`. Muse v0.0.23 visual audit 0/71 `SETTLED`, 1/5 hover losses [CITED]. Rates apply to their cells and windows. Branch smoke does not certify release speed. Installed Run rates and version A/B are absent. Human time, signed-in effects and matched REL37 throughput absent. [#85](https://github.com/oguirado/Standpoint/issues/85) · [Discussion #54] |

[Discussion #54]: https://github.com/oguirado/Standpoint/discussions/54

## Edges

[Control](contracts/control-v2.schema.json), [launch](contracts/launch-v1.schema.json), [observation](contracts/observation-v1.schema.json), [decision](contracts/decision-v1.schema.json) and [live wire](contracts/wire.py) define request, frame and effect boundaries. `control.py::RequestStore.claim_observation` binds claims.

Program delivery `computer_use.py::exchange_proposal` → `bindings/src/lib.rs::Client::proposal` → `src/authority.rs::Job::run`. Browser delivery `bindings/src/lib.rs::Session::browser_input` → `src/authority.rs::Binding::browser_input`. Proof `effects.py::verification_result`.

Profile D binds minimal `action` to opaque `context`. `ready_include`/`successor_include` shape `result.observation` (`NestedObservation`). [Proposal and verification examples](docs/RUNBOOK.md#browser-and-program-sessions)

## Findings

Task-free MCP echoes `pace`/`risk_ceiling`, defaults to `--viewer none`. After viewer Return, resume and observe (`NO_LEASE` on interrupted handback). Generic Chrome can lack owned input. Wayland gives `wayland_unsupported`. Unknown delivery fences input. Installed display concurrency unproved. RL1 Lab overlays own moved authority/CDP/IPC/X11 tests. Resident startup stays in `src/ipc.rs` (`d29e023` [CITED]). [Tool map](contracts/tool-map.v1.json)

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
| `standpoint.cli.profile-list` | `standpoint profile-list` | CLI |
| `standpoint.cli.profile-delete` | `standpoint profile-delete` | CLI |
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
