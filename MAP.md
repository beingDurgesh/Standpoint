# Standpoint truth map

For release `0.0.25`, `lab.lock` pins exact-release Lab. Evidence includes post-release CL1 and Lab E2E5 diagnostics on installed `0.0.24` [CITED]. [Release notes](CHANGELOG.md) · [Operations](docs/RUNBOOK.md).

## Promises

Bare Python paths start at `standpoint/`. `tools/tool_map.py::check_coordinates` checks anchors.

| Surface | Owning implementation | Evidence and limits |
|---|---|---|
| MCP dispatch, capabilities and remedies | `protocol.py::OperationRegistry._normalize` validates requests. `protocol.py::_violation` traces disjoint const/enum kinds. `control.py::Dispatcher._dispatch` and `coordinator.py::TransportCoordinator._dispatch` bind and replay. `coordinator.py::TransportCoordinator._capabilities` projects lanes, blockers and map digest. `control.py::project_reply_remedy` and `control.py::serve_cli` project remedies. | MU10 checks offending launch-list and expectation fields with zero dispatches and claims [CITED]. GTCX, CAPREMEDY, ISS35 and AUDISS35 cover refusal parity. HV010 preserves `HOLD`, `STALE_FRAME`, `NO_LEASE` and `INPUT_UNCERTAIN`. `mcp.py::_bound_proposal` rechecks custody and fences. Foreign or malformed contexts yield `invalid_context`. `src/lib.rs::Fault` carries native refusals. |
| MCP reply timing | `mcp.py::_tool_reply`, `mcp.py::_native_reply_spans` and `mcp.py::_timing_buckets` account for exclusive spans through encoding. `mcp.py::_native_window` excludes proposal `pointer_park` from public stages. Run parking stays in native `cdp`. | PERF3 plants a delay. D54TIM1 attributes non-native Browser successor work to `dispatch_breakdown.successor_projection`. TIM2/TIM3 join live MCP revision to the receipt, wheel, runtime and native release artifacts. MCP reply, client wall and native Run measure separate intervals. Matched release timing is absent. [Timing](docs/RUNBOOK.md#mcp-reply-timing) · [Schema](contracts/timing-v1.schema.json) |
| Program and Browser discovery | `discovery.py::ProgramInventory.list` and `discovery.py::BrowserInventory.list` scope cursors to queries. `src/environment.rs::program_roots` admits trusted executables. `bindings/src/lib.rs::browser_profile_metadata` reads Chrome metadata. | Installed gedit `fda5f98` and Chrome metadata `089650b` [CITED]. GAMES1 covers open/click/close, `unsupported_launch_policy` and `executable_replaced`. Live pagination proof is absent. |
| Session open and display custody | `coordinator.py::SessionActor.open` binds custody. `session.py::_reserve_display` checks range and sockets. `src/environment.rs::Owned::open_program` and `src/environment.rs::Owned::open_owned_browser` open natively. `src/ipc.rs::handle_queued` uses `src/authority.rs::with_open_budget` for cutoff and rollback across MCP, profile and legacy routes. `src/authority.rs::open_fault` retains `stage`/`rollback_proved`. `src/environment.rs::Owned::blocks_display` fences reuse. | AUDISS39, HV012 and AUDHV012 cover cutoff, rollback and profile copy reserve. HV013 passes the parent allowance through `src/lib.rs::budget::RequestBudget`, `program.py::bounded_child` and `src/ipc.rs::call_pinned_within`. HV011 makes `active_session_limit` and `display_range_exhausted` terminal `HOLD` with `close_session_and_submit_new_request`. Admitted opens remain pollable. Installed opens/clones at `fda5f98`, `51412fe` and `089650b` [CITED]. Current live cutoff proof is absent. |
| Fresh Chrome on GPU-less x86_64 | `src/profile.rs::fresh_renderer_policy` selects verified packaged SwiftShader or the GPU-disabled fallback. `src/profile.rs::swiftshader_bundle` validates library and manifest. `src/cdp.rs::software_renderer_args` preserves explicit renderer switches. `src/cdp.rs::ProfilePort::pipe` separates GPU diagnostics from primary CDP RPCs. | X86G hosted smoke at `f78cf6e` used `main` controls and sanitized renderer/hover diagnostics [CITED]. X86C covers pre-hover ACK failure. A missing or invalid bundle selects `--disable-gpu` on eligible launches. Current hosted and renderer-only effect/timing proof is absent. |
| Close, EOF and human return | `coordinator.py::SessionActor.request_close` binds current and eligible prior contexts. `src/environment.rs::Owned::close_owned` drains owned sessions. `src/environment.rs::Owned::close_instance` and `src/environment.rs::Owned::census_escapes` own Program teardown. `coordinator.py::_browser_close_summary` and `coordinator.py::_program_close_summary` project `close_method` and optional `close_phases`. `coordinator.py::TransportCoordinator._shutdown` fences input with `connection_closing` and holds custody until a successful sweep. `coordinator.py::SessionActor.resume` checks human return and delivery. | ISS29/AUDISS29 cover Browser `graceful`/`group_drain` and waits. CL1 covers Program WM_DELETE_WINDOW, group/escapee TERM-to-KILL and late reaping, with installed Evince in Lab [CITED]. Phases give `elapsed_ns`/`outcome` and eligible Program `survivors`. On `CLEANUP_UNPROVED`, `error_detail` reason `program_residual` identifies remaining custody and display disposition. HV002/AUDHV002 cover EOF retry. D60MCP covers replay and fresh-ID retry. Installed close/EOF at `fda5f98` and clone cleanup at `089650b` [CITED]. Installed #89 reproduction and human-return proof are absent. |
| Observation, raster and OCR | `src/cdp.rs::ProfilePort::first_paint_pending` and `src/authority.rs::Binding::capture` join Browser readiness. `coordinator.py::SessionActor._await_visual` bounds recapture. `observation.py::public_observation`, `observation.py::_ocr` and `observation.py::_label_retained_marks` project views, OCR and crop labels. `src/vision.rs::Raster::marks` and `src/vision.rs::Crop::ocr_bounded` own native vision. `coordinator.py::TransportCoordinator._finish_context` strips raw nested bindings. | ISS71 covers `browser_first_paint_pending` and painted-empty controls. MU2 covers `browser_visual_pending`, retained CDP fields, blank frames and bounded recapture. HV013 bounds capture and AX reads with `capture_unavailable` or `capture_deadline_exceeded` for a discarded view. I9/AUDISS41 cover OCR budget, language and `ocr_invalid_lang`. MU1 covers context-free `NestedObservation`. MU3 revokes full-form Program raster offers on image failure and replay. MU9 Lab fixtures check painted raw/retained marks and OCR spawning. Spanish OCR accuracy and original MU2 reproduction remain open. |
| Program semantic actions and visual readiness | `program.py::_execute_edit` binds focus. `src/atspi.rs::Editable::proves_insert` checks text and caret. `observation.py::_program_raster_actions` and `src/authority.rs::ProgramEdit::joined_raster_input` require a native witness. `src/x11.rs::modal` revalidates ancestry, inventory and focus. | Installed editor insert/save at `fda5f98` [CITED]. HV017 accepts Enter alongside Return in owned gedit Save As and proves the persisted copy. DMOA covers Calc SUM and stale edits. HV004/AUDHV004 cover malformed hints. HV014/HV015 cover focus and native AX readiness/omissions. MU3 keeps proved offers in compact or target-bearing views. Foreign editables refuse `invalid_editable_target`. Installed Calc and semantic-click proof is absent. |
| Owned Browser actions | `coordinator.py::OwnedBrowser.execute` resolves a live receiver. `src/cdp.rs::ProfilePort::owned_input` binds the document, hit-tests and checks focus or replacement. `src/cdp.rs::ProfilePort::script_click_effect` checks same-document change around the trusted click for proposals. `coordinator.py::SessionActor._browser_settlement` checks the successor. | ISS78 settles witnessed script-button changes and leaves hit-only clicks `UNPROVED`. Lost successor advises `inspect_session`. CLK3/X86E/X86G cover landing/hover, DMOB field readback/autocomplete, and AUDISS35 zero-dispatch refusals. Replacement can refuse `stale_browser_target`. Installed clicks at `51412fe` and `089650b` [CITED]. Signed-in effects remain open. |
| Browser single-select and submit | `observation.py::public_target` projects `targets[].select` with current selection, bounded options and omission markers. `src/cdp.rs::ProfilePort::select_input` selects by exact label/value or navigation key. `src/cdp.rs::ProfilePort::handled_select_submit` witnesses trusted default-prevented submit on forms with selects. | BS1 covers readback and input/change events, `browser_option_absent`, `browser_option_ambiguous`, `browser_option_disabled` and a reverted value (`UNPROVED`). ISS74 validates full/compact views and rejects extra or over-bound fields under `$defs/Target` and `$defs/Select` in `contracts/observation-v1.schema.json`. Run refuses select targets with `unsupported_capability` before dispatch. |
| Browser tooltip, tabs and modal custody | `src/cdp.rs::ProfilePort::wait_for_tooltips` can park the pointer on a proved inert owned margin. `src/cdp.rs::ProfilePort::recheck_after_tooltip` refreshes the field witness. `src/cdp.rs::ProfilePort::dispatch_watched_tab_input` joins document proofs and tab inventory. `observation.py::compact_browser_tabs` projects tab summaries. `src/cdp.rs::Port::dialog_event` preserves modal identity. | BT1/BT2 cover clearing overlap, `effect.pointer_park`, tight room and cancellation. Persistent overlap yields `REFUSED`, `browser_tooltip_overlap` and `not_sent`. AUDISS45 covers loader/owner negatives. AUDHV003 rejects duplicate dialogs with `invalid_cdp_reply` and withholds ACK settlement on `js_dialog_identity_unresolved`. MU3 preserves raw full-form Browser tab views and their eligible shortcuts. |
| Visual gestures and keys | `coordinator.py::SessionActor.propose` checks the frame and point. `src/action.rs::Proposal::normalize_visual` closes the action. `src/authority.rs::visual_gesture` builds it. `src/authority.rs::Visual::execute_grounded` rechecks grant, frame and epochs before `src/authority.rs::Binding::dispatch` sends. `coordinator.py::SessionActor._raster_effect` checks the change. `src/x11.rs::HoverDamage` bounds teardown and retires ambiguous connections. | GEST1/DMOK exercise GTK, Chrome, Calculator, terminal and Blender. AUDISS11 covers revoked offers and drawable fallback. `stale_target` refuses before dispatch. ISS56/ISS58 retain `UNPROVED` for effects without a causal witness. HV005 uses an independent XRes census with omitted-destroy and buffered-motion contrasts. HV016 joins stable owned Program successors and rejects reflow or transient receivers. Installed gesture and hosted HV005 proof is absent. |
| Wait and recovery | `coordinator.py::SessionActor.verify` and `coordinator.py::SessionActor._rejoin` recover delivery. `coordinator.py::TransportCoordinator._accepted` journals the deadline retained by `coordinator.py::_ProposalReady`. `coordinator.py::TransportCoordinator._run_tracked` retires a late frame and `coordinator.py::TransportCoordinator._draining_outcome` replays the terminal. `control.py::RequestStore._lookup` checks the claim. | HV008 covers proof replay and retired context, ISS40 covers projection expiry, and HV009 checks original token, scope, principal, binding and pre-normalization request. Historical replies omit successor authority. Mismatches can yield `REQUEST_ID_CONFLICT`, `invalid_context` or `UNCERTAIN_OUTCOME`. D60MCP covers recovery without redispatch. Installed replay at `fda5f98` [CITED]. |
| Chrome profile and keyring | `src/profile.rs::Candidate::lease` protects the idle legacy root. `src/profile.rs::Candidate::copy_owned_to` leaves readiness time. `src/environment.rs::Owned::secrets_route` scopes Secret Service for account clones and supports opt-out. | Seed and generated clone copy, churn, refusal and cleanup at `51412fe` and `089650b` [CITED]. Disposable fixtures cover secret scoping and removal. HV012 covers `profile_clone_timeout` and proxy rollback. Installed legacy lease and signed-in effects remain open. |
| Prepared VM custody | `discovery.py::PreparedVmInventory` reads `prepared_vm.py::PreparedVmRegistry`. It checks asset/launcher pins, reserves the guest and binds the console. | Fixtures cover `VM_PIN_MISMATCH`, a foreign listener and rollback. Installed guest boot proof is absent. |
| Prepared serial VM | `prepared_vm.py::PreparedVmRegistry.reserve` selects PTY custody. `coordinator.py::SerialVmActor._observe` publishes `text_screen`. `coordinator.py::SerialVmActor._execute_serial` uses the native route or `prepared_vm.py::_SerialConsole.perform`, both joining at `coordinator.py::SerialVmActor._settle_serial`. | Fixtures cover Firecracker admission, dual-reader refusal, replay, wrong assets and live-group cleanup. An adapted x86_64 QEMU audit saw `INPUT_UNCERTAIN`. An unregistered guest refuses `VM_NOT_REGISTERED`. R17 KVM scope is below. |
| Graphical VM and saved console | `mcp.py::EndpointControl.dispatch_mcp` binds the endpoint. `src/ipc.rs::endpoint_dispatch` checks selector and run. `src/vm.rs::Viewer::deliver` requires guest ACK and changed-region digest. | Fixtures cover custody, replay, `foreign_endpoint_binding` and `guest_effect_missing`. Detach proves viewer removal. Guest liveness requires a separate witness. Installed guest effect and CLI proof is absent. |
| CLI and resident | `cli.py::_serve_control` selects MCP or raw CLI. `control.py::BoundControl._window` checks viewer and lease. `cli.py::_profile_request` and `cli.py::_endpoint_request` route host operations. `cli.py::_doctor` holds checked directories. `cli.py::_private_socket_path` may relocate deep sockets via `cli.py::_socket_roots` (TMPDIR, private XDG_RUNTIME_DIR, trusted /tmp). | Task-free install `fda5f98` [CITED]. AUDHV001 covers paired startup and directory replacement. RN1 exercised an installed 200-byte run path [CITED]. Unknown CLI options fail. Installed-wheel doctor, task-bound and Host proof is absent. |
| Native attachment and outcome readback | `cli.py::_run_attached` handles attachments. `bindings/src/grounding.rs::Preparation::decode_live` rechecks publication. `goal_readback.py::browser_readback`, `goal_readback.py::editor_readback` and `outcome.py::editor_evidence` bind independent outputs. | Mock hosts cover preparation, rejoin and post-cleanup readback. Republication refuses `changed_ground_publication`. Installed resident attachment proof is absent. |
| Capture, peer and viewer identity | `src/authority.rs::Binding::sample_frame` samples X11. `src/ipc.rs::receive` checks extent/digest and `src/ipc.rs::authenticate_with` pins the peer. `src/bin/standpoint-viewer.rs::qualify` checks visible geometry. `measurement.py::movement_join` joins references and clocks. | Fixtures cover `invalid_frame_digest`, `foreign_endpoint`, covered paint and closed measurement streams. Installed peer, viewer paint and positive `useful_bytes` joins are absent. |
| Install and release | `install/linux/wheel_backend.py` checks inventory, members and RECORD. `install/linux/release.py::manifest` pins native generation. `src/bin/standpoint-install.rs::verify_artifacts` and `runtime_identity.py::admit_native_runtime` verify assets/runtime. `.github/standpoint_smoke.py::main` exercises installed discovery. | REL25 pins `fd6ca0873dc26a989e852f75f64849c909fa883c` and checks the aarch64 wheel and MCP handshake at `ee398b0` [CITED]. X26's `install/linux/install.sh` uses a verified private copy on eligible memfd denial. MU4's `src/bin/standpoint-install.rs::check_python_for` admits eligible Ubuntu x86_64 `cp312` patch builds. Refusals include `wrong_python_abi`, `python_abi_mismatch`, `python_identity_mismatch`, `artifact_drift` and `host_manifest_mismatch`. Installed exact-pair and current hosted proof is absent. |

## Bounded runs over MCP

`coordinator.py::TransportCoordinator._probe_mcp_run` checks the selected host, loaded runtime and tool-map identity. `protocol.py::negotiated_run` checks revision, schema and authenticated native policy. `coordinator.py::TransportCoordinator.enable_mcp_run` publishes `standpoint_run` and `result.run` together on dynamic MCP Profile D. RN1 keeps both after matched startup failure with `result.run.available=false`, a remedy and pre-dispatch `REFUSED`. Identity or negotiation mismatch withdraws both. Raw control, resident profiles and endpoint MCP have separate inventories. Modes are `execute` and `rejoin` with MCP cancellation. [Run operations](docs/RUNBOOK.md#run-a-bounded-plan) · [Run schema](contracts/standpoint-run-v1.schema.json)

| Component | Owning implementation | Evidence and limits |
|---|---|---|
| Execute, cancel and rejoin | `coordinator.py::TransportCoordinator._dispatch_run` binds an opaque context and retained frame. `coordinator.py::TransportCoordinator._run_native` checks custody, routes cancellation and rejoins the claim. `src/ipc.rs::pinned_run_capabilities` probes the authenticated branch. | R13/AUDR13 cover sealed bodies and priority cancel. R14/AUDR14 cover discovery withdrawal, stale grants and lost reply. R14 installed Browser `93f4476` `PASSED` with matching Chrome readback, `verified_prefix=3`, `dispatch_count=[1,1,0]`, `run_body_changed` and `CLOSED` with `owned_objects_absent=true` [CITED]. Missing or foreign rejoin keys refuse `unknown_run`. Full installed Run proof is absent. |
| GUI route admission | `src/ipc.rs::run_policy` advertises `atspi`, `cdp` and `visual`. `src/run_protocol.rs::admit` binds route, locator, expectation and deadlines. Semantic ID/relation uses state or CDP document proof for click/key and value for type. Visual point/match uses region proof. `src/ipc.rs::run_capabilities` publishes `cdp_steps`, mirrored by `tools/tool_map.py::run_capability_fixture`. | R01/AUDR01 cover schema/native parity. ISS75 checks observed offers, activation/Enter `activation_min_room_ms` and zero-dispatch refusals. Unoffered and select targets refuse `unsupported_capability`. Editable click with document proof and non-Enter key with document proof refuse `unsupported_expectation`. Admission refuses non-LF control characters in `type` text with `invalid_text`. |
| Grounding and GUI execution | `src/run_executor.rs::RunJob::execute` queues and grounds. `src/run_grounding.rs::Template::find` matches live bytes and `src/run_ax.rs::Reader::read` binds AT-SPI. `src/cdp.rs::ProfilePort::run_edit_on` and `src/run_executor.rs::Delivery::browser_transition` own edit and document proofs. `src/authority.rs::StagedRasterClick` binds hover. `src/run_grounding.rs::Grounding::committed` advances the baseline. `src/run_executor.rs::Visible::verify` checks Calculator paint. | GUI fixtures include R08/R11/R12/RS2. ISS75 covers offered edits and link/form navigation. ISS77 covers AT-SPI type, separate Return and pre-dispatch LF refusals. MU5 owned-Browser raster clicks without click-bound CDP readback retain ACK, end `UNPROVED`/`region_change_unproved` and leave successors `NOT_ATTEMPTED`. Bound clicks and R11 mixed continuation settle in live Chrome fixtures. RS1 covers stale overlap. GT1 settled 80/80 Calculator steps across 20/20 runs [CITED]. Unchanged display remains `UNPROVED`. Installed route matrix is absent. |
| Durable prefix and reactor | `src/run_journal.rs::Ledger::admit_run` claims plan/scope. `src/run_journal.rs::Run::step` records intent then syncs terminal proof before advancing. `src/run_journal.rs::Run::step_with_next` can join an eligible terminal with the exact next intent. `src/run_reactor.rs::Owner::queue` serializes writers and `src/run_reactor.rs::PendingInput::send` rechecks authority. | R04/R05/AUDR05 cover partial prefix, missing terminal, cancel and uncertain writes. HV006 refuses excess callers. AUDHV007/R18 cover legacy replay, bounded reservation, paired sync and crash fencing. A fenced ledger refuses `run_fenced`. Public chain fields remain reserved. |
| Prepared serial plans | `coordinator.py::TransportCoordinator._project_run_routes` lists eligible prepared QEMU sessions in `result.run.serial_sessions` with `min_room_ms.serial`. `src/ipc.rs::SerialSession::status` checks custody, `src/run_serial.rs::Serial::snapshot` binds the grant, and `src/ipc.rs::SerialSession::execute` drives nonce proof/rejoin. `src/ipc.rs::commit_serial_refusal` journals zero-dispatch refusals and `src/run_serial.rs::Serial::close` checks guest and PTY removal. | R15/AUDGR15/AUDHV006 cover invalid proof, `queue_overflow`, uncertainty and teardown. Paired R17 covers 11/11 serial route cases and 2/2 pinned KVM cases with `SETTLED` poweroff and absent guest/PTY [CITED]. AUDR17 adds churn and descendant cleanup. Proof of installed exact-pair KVM and matched timings is absent. |
| Passive profiles and hover canaries | `src/run_executor.rs::Report::record_shadow` records passive votes. `V1` checks digest visibility after acknowledged nonvisual input. `src/cdp.rs::h1` probes hover and `src/cdp.rs::c1` samples a latch. `src/authority.rs::canvas` and `src/x11.rs::canvas` own H3 calibration. `src/run_executor.rs::OverlapScheduler` and `src/run_journal.rs::overlap` own PS1 test-build overlap. | PH1/PC1 default off. PG1 release settlement off. SH0/AUDSH0 join independent oracle, trace and custody. PH3/AUDPH3 exercise point-local paint and serial fallback. PS1 journals guarded raster drain. PH2 stages test-only H2 motion after a validated predecessor effect and waits for its terminal before pressing. Public Run refuses `settlement` and `max_in_flight`. Canary votes carry no input authority. |
| Lab timing and E2E comparisons | R16 requires identity, announced A/A and AB/BA, step readback and custody. E2E1/AUDE2E1/E2E2 compare scripted, single and grouped MCP in Lab. | E2E4 installed `0.0.19` Calculator passed 4/4 per arm. Grouped B2 was `SKIPPED`. BT2's private source build settled 7/7 with readback and `CLOSED` [CITED]. MU8 adds independent Calculator readback. E2E5 diagnostics on installed `0.0.24` passed scripted/single for web journey, tabs and Writer. Nautilus `FAILED` and grouped visible input was `SKIPPED` [CITED]. Human baselines, matched throughput and signed-in effects are absent. |

## Edges

- [Control](contracts/control-v2.schema.json), [launch](contracts/launch-v1.schema.json), [observation](contracts/observation-v1.schema.json), [decision](contracts/decision-v1.schema.json) and [live wire](contracts/wire.py) define request, observation, frame and effect boundaries. `coordinator.py::SessionActor.dispatch` and `control.py::RequestStore.claim_observation` bind live claims.
- Program input crosses `computer_use.py::exchange_proposal`, `bindings/src/lib.rs::Client::proposal` and `src/authority.rs::Job::run` to `effects.py::verification_result`. Browser input crosses `bindings/src/lib.rs::Session::browser_input` and `src/authority.rs::Binding::browser_input`.
- Runtime identity joins the release manifest, interpreter, dependencies, native extension and host binary. [Install digests](docs/AGENT_INSTALL.md#bootstrap-once) · [Lab pin](docs/RUNBOOK.md#release-qualification)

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
