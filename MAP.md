# Standpoint truth map

Start with [README](README.md) for support, [Agent installation](docs/AGENT_INSTALL.md) for a standalone install, and the [Runbook](docs/RUNBOOK.md) for operations. Bare Python filenames in source coordinates start at `standpoint/`. Historical installed witnesses apply to their cited builds. Use the Product revision and its `lab.lock` for exact-release qualification. The companion Lab map indexes runners, fixtures and accepted evidence.

## Promises

| Surface | Owning implementation | Evidence and limits |
|---|---|---|
| MCP dispatch, capabilities and remedies | `protocol.py::OperationRegistry._normalize` validates requests. `control.py::Dispatcher._dispatch` and `coordinator.py::TransportCoordinator._dispatch` bind and replay them. `coordinator.py::TransportCoordinator._capabilities` projects active lanes, blockers and map digest. `control.py::project_reply_remedy` and `control.py::serve_cli` project recovery and redacted validation details. | Installed registry discovery at `51412fe` [CITED]. GTCX, CAPREMEDY, ISS35 and AUDISS35 cover typed refusals, active-session limit recovery, raw/MCP schema paths and zero-dispatch parity. Installed AUDISS35 overlay evidence includes the MCP-only `result.run` split. |
| MCP reply timing | `mcp.py::_tool_reply` and `mcp.py::_native_reply_spans` join exclusive Python/native spans through content encoding. `mcp.py::_timing_buckets` accounts for queueing and overlap. | PERF3 includes a planted delay. D54TIM1 attributes non-native Browser successor work to `dispatch_breakdown.successor_projection` when requested. TIM2/TIM3 bind Lab captures to the installed revision, wheel, runtime and release artifacts. Client wall and native Run timing are separate clocks. No throughput follows from a stage sample. [Timing](docs/RUNBOOK.md#mcp-reply-timing) |
| Program and Browser discovery | `discovery.py::ProgramInventory.list` and `discovery.py::BrowserInventory.list` scope cursors to their query. `src/environment.rs::program_roots` admits trusted executables. `bindings/src/lib.rs::browser_profile_metadata` reads Chrome metadata. | Installed gedit discovery at `fda5f98` and generated Chrome metadata at `089650b` [CITED]. GAMES1 (`cc797a3`) covers trusted game discovery, open, click and close plus executable-root refusals. Live pagination remains open. |
| Session open and display custody | `coordinator.py::SessionActor.open` binds host, display, caller and epochs. `program.py::open_program` and `coordinator.py::open_browser` enter `src/environment.rs::Owned::open_program` or `src/environment.rs::Owned::open_owned_browser`. `session.py::_reserve_display` checks the range, abstract socket and X11 paths. | Installed gedit at `fda5f98`, Browser seed clone at `51412fe` and fresh/clone Chrome at `089650b` [CITED]. Display contention, exhaustion, namespace temporary roots and typed rollback are covered by fixtures. Generic browsers can lack owned input. |
| Fresh Chrome on GPU-less hosted x86_64 | `src/profile.rs::fresh_renderer_policy` selects verified packaged SwiftShader or the GPU-disabled fallback. `src/profile.rs::swiftshader_bundle` validates the library and manifest. `src/cdp.rs::ProfilePort::pipe` keeps GPU diagnostics separate from primary CDP RPCs. Existing switches and GPU hosts keep their renderer selection. | Hosted x86_64 smoke passed at X86G's `f78cf6e` with contemporaneous controls [CITED]. Smoke captures sanitized renderer and hover diagnostics. Renderer selection alone proves no latency bound or click effect. |
| Close, EOF and human return | `coordinator.py::SessionActor.admits` and `coordinator.py::SessionActor.request_close` bind eligible and preceding close contexts. `coordinator.py::SessionActor.close` and `coordinator.py::TransportCoordinator._shutdown` prove removal or retain custody. `src/environment.rs::Owned::close_owned`, `cli.py::_owned_host` and `coordinator.py::_browser_close_summary` join native and resident close phases. `coordinator.py::SessionActor.resume` requires human return and known delivery when fenced. | Historical installed `CLOSED` and EOF with `owned_objects_absent=true` at `fda5f98` and clone cleanup at `089650b` [CITED]. D60MCP covers sync and async token retirement, exact replay and fresh-ID retry after `CLEANUP_UNPROVED`. ISS29/AUDISS29 cover optional verified Browser `close_method`, profile notify/owner TERM waits, TERM-grace group drain and bounded resident exit. EOF verdicts still come from process/receipt custody checks. Installed human return and current installed phase qualification are AUSENTE. |
| Observation, raster and OCR | `coordinator.py::SessionActor.observe` publishes `observation.py::public_observation`. `observation.py::_ocr` projects validated line boxes and text. `src/vision.rs::Crop::ocr_blocks_bounded` runs Tesseract. `observation.py::_label_retained_marks` batches label crops. Compact semantic views include labels on request and views without semantic targets label marks by default. | Installed gedit AT-SPI and Chrome raster/CDP at `fda5f98`, `51412fe` and `089650b` [CITED]. I9 exercises language selection, validated blocks and live sparse text. ISS40 covers expired successor projection with a fresh-observe remedy after proof. Spanish audit accuracy and requested descriptions remain open. |
| Program semantic actions | `program.py::_execute_edit` binds the focused editable. `src/authority.rs::Visual::execute_visual` rechecks receiver and geometry. `src/atspi.rs::Editable::proves_insert` verifies text and caret. Semantic clicks recheck owned-window or modal targets. | Installed editor insertion at `fda5f98` and bootstrap save/readback [CITED]. DMOA (`3ef55d5`) covers Calc cell input, SUM readback, stale-editable refusal and visual fallback. Focused insert and qualified Save As have scrollbar/caret, stale-focus and modal refusal fixtures. Installed Calc and semantic-click qualification remain open. |
| Owned Browser actions | `coordinator.py::OwnedBrowser.execute` resolves the current target. `src/cdp.rs::ProfilePort::owned_input` binds the document, hit-tests and verifies focus or replacement before `coordinator.py::SessionActor._browser_settlement` checks the successor. | Installed clicks and stale refusal at `51412fe` and `089650b` [CITED]. CLK3 (`eaa70d5`) and X86E/X86G cover pointer landing and cold hover. DMOB (`697db7a`) covers field-value readback, owned autocomplete and unobstructing tooltips with popup/frame contrasts. AUDISS35 covers typed zero-dispatch rejection. Signed-in account actions remain AUSENTE. |
| Visual gestures and keys | `coordinator.py::SessionActor.propose` checks frame and point, `src/authority.rs::visual_gesture` dispatches and `coordinator.py::SessionActor._raster_effect` verifies the change. | GEST1 and DMOK (`ba46da4`) exercise disposable GTK, Chrome, Calculator, terminal and Blender. ISS56/ISS58 cover canvas effects that stay `UNPROVED` without an input-bound witness and cancellation across staged hover/press. Successor geometry and a changed image alone give no settlement. Installed gesture qualification remains open. |
| Wait and recovery | `coordinator.py::SessionActor.verify` reports pending and uses `coordinator.py::SessionActor._rejoin` for unknown delivery. `coordinator.py::_SuccessorView` tracks successor publication independently of terminal proof. | Installed replayed `SETTLED` at `fda5f98` [CITED]. ISS40 fixture contrast retains the proved terminal with an observe remedy if projection times out. D60MCP tests exact request replay and recovery without redispatch. |
| Chrome profile and keyring | `src/profile.rs::Candidate::lease` protects the legacy idle root and `src/profile.rs::Candidate::copy_to` copies into the owned profile. `src/environment.rs::Owned::secrets_route` scopes Secret Service for account clones and supports opt-out. | Installed seed and generated clone copy, churn, refusal and cleanup at `51412fe` and `089650b` [CITED]. Disposable cookie/keyring fixtures cover scoping and removal. Installed legacy lease and live signed-in effects remain open. |
| Prepared VM custody | `discovery.py::PreparedVmInventory` reads `prepared_vm.py::PreparedVmRegistry` records. The registry checks asset and launcher pins, reserves the guest and matches console ownership. | Fixtures cover bad pins, a foreign listener and rollback. Installed prepared guest boot remains open. |
| Prepared serial VM | `coordinator.py::SerialVmActor._observe` publishes bounded `text_screen`. `prepared_vm.py::_SerialConsole` advances the nonce-bound exchange. `coordinator.py::SerialVmActor._settle_serial` checks proof sequence. `prepared_vm.py::_SerialConsole._poweroff_effect` requires clean reaping for Ctrl+D poweroff. | Native QEMU profile, serial replay, Firecracker admission and stuck/nonzero-exit contrasts are fixtures. The external adapted x86_64 QEMU audit saw `INPUT_UNCERTAIN`. Native installed serial poweroff remains open. |
| Graphical VM and saved console | `mcp.py::EndpointControl.dispatch_mcp` binds the provisioned endpoint. `src/ipc.rs::endpoint_dispatch` checks selector and run. `src/vm.rs::Viewer::deliver` requires a guest acknowledgement and changed-region digest. | Prepared and saved-console fixtures cover custody and replay. Installed guest effect and CLI qualification remain open. Detach proves viewer removal. Guest liveness requires its own check. |
| CLI and resident | `cli.py::_serve_control` selects `mcp.py::serve` or `control.py::serve_cli`. `control.py::BoundControl._window` checks viewer and lease. `cli.py::_profile_request` and `cli.py::_endpoint_request` route host and endpoint commands. | Installed task-free MCP at `fda5f98` [CITED]. Recorded resident editor and viewer controls have fixtures. HV001 covers private runs-directory refusal before resident contact and deep socket relocation. Installed resident doctor, task-bound and Host qualification remain open. |
| Native attachment and outcome readback | `cli.py::_run_attached` handles native attachments. `bindings/src/grounding.rs::Preparation::decode_live` rechecks publication. `goal_readback.py::browser_readback`, `goal_readback.py::editor_readback` and `outcome.py::editor_evidence` bind application effects to independent output. | Mock-host fixtures cover decision preparation, rejoin and readback after cleanup. Installed resident attachment qualification remains open. |
| Capture, peer and viewer identity | `src/authority.rs::Binding::sample_frame` samples X11. `src/ipc.rs::receive` checks identity, extent and digest. `src/ipc.rs::authenticate_with` checks the pinned peer. `src/bin/standpoint-viewer.rs::qualify` checks visible geometry. `measurement.py::movement_join` joins frame references and clocks. | Fixtures cover extent, pinned-peer swaps, covered paint and closed measurement streams. Independent installed peer, viewer paint and positive `useful_bytes` joins remain open. |
| Install and release | `install/linux/wheel_backend.py` checks tracked inventory, members and RECORD. `install/linux/release.py::manifest` pins the native generation. `src/bin/standpoint-install.rs::verify_artifacts` and `runtime_identity.py::admit_native_runtime` verify artifact and runtime identity. | Matching revision admitted and altered runtime refused at `51412fe` [CITED]. ISS36/ISS36B exercise typed installed runtime-manifest diagnostics. Bootstrap covers installed editor save and cleanup. Current full exact-pair qualification is AUSENTE. [Release qualification](docs/RUNBOOK.md#release-qualification) |

## Bounded runs over MCP

`coordinator.py::TransportCoordinator.enable_mcp_run` probes the selected installed host. `protocol.py::negotiated_run` joins the build revision, tool-map digest, generated input schema and native route policy before `coordinator.py::_FacadeRegistry.set_run` publishes `standpoint_run` and capabilities `result.run` together. This is the dynamic MCP Profile D variant. Raw control, resident profiles and endpoint MCP have their own inventories. A mismatch withdraws the variant. [Run operations](docs/RUNBOOK.md#run-a-bounded-plan) · [Run schema](contracts/standpoint-run-v1.schema.json)

| Component | Owning implementation | Evidence and limits |
|---|---|---|
| Execute, cancel and rejoin | `coordinator.py::TransportCoordinator._dispatch_run` binds execute to opaque context and retained native frame. `coordinator.py::TransportCoordinator._run_native` rechecks custody, binds the request to cancellation and rejoins the existing claim. `src/ipc.rs::pinned_run_capabilities` probes the authenticated branch. | R13/AUDR13 exercise authenticated sealed bodies, swapped bindings and priority cancellation. R14/AUDR14 exercise discovery withdrawal, stale grants, pre-Start cleanup and lost reply. The R14 reviewer installed Browser case on writer build `93f4476` recorded `PASSED`, matching Chrome readback, `verified_prefix=3`, `dispatch_count=[1,1,0]`, `run_body_changed` and `CLOSED` with `owned_objects_absent=true` [CITED]. Full installed run qualification and throughput are AUSENTE. |
| GUI route admission | `src/ipc.rs::run_policy` advertises `atspi`, `cdp` and `visual`. `src/run_protocol.rs::admit` binds current observation, route, locator, expectation and deadlines. Semantic ID and relation locators support click/key with state proof and type with value proof. CDP click/key also admit document proof. Graphical point and match locators admit click_at, right_click, scroll, type or key with region proof. Read checkpoints have their own predicates. | R01/AUDR01 prove schema/native admission and receipt parity. R11/R12 live private fixtures exercise representative CDP, GTK, and raster paths including matches and relations. Admission alone authorizes an attempt. A route can stop on `UNPROVED`, stale binding, unsupported action or uncertain delivery. |
| Grounding and GUI execution | `src/run_executor.rs::RunJob::execute` queues the writer and grounds each step. `src/run_grounding.rs::Template::find` matches live bytes. `src/run_ax.rs::Reader::read` reads the authenticated application/window. `src/cdp.rs::ProfilePort::owned_input` and `src/authority.rs::StagedRasterClick` own semantic Browser input and raster hover preparation. | R08, R11 and R12 cover private successors, bounded capture reuse, multi-claimant focus refusal and input-bound paint. Inert hover and unsupported paint can remain `UNPROVED`. Installed full route-matrix evidence is AUSENTE. |
| Durable prefix and reactor | `src/run_journal.rs::Ledger::admit_run` claims the plan and scope. `src/run_journal.rs::Run::step` records intent before input and syncs the terminal before advancing the prefix. `src/run_reactor.rs::Owner::queue` serializes writes. `src/run_reactor.rs::PendingInput::send` rechecks authority at delivery. | R04/R05/AUDR05 exercise duplicate runs, partial prefix, missing terminal, cancellation and uncertain writes. HV006 refuses the excess caller while preserving admitted writers. Uncertain delivery fences further input. |
| Internal serial adapter | `src/run_serial.rs::Serial::snapshot` publishes a holder-bound text view and `src/run_serial.rs::SerialExecutor::execute` joins nonce-bound proof to the journal. `src/run_serial.rs::Serial::close` checks guest and PTY removal. | R15/AUDGR15 fixtures cover invalid proof, uncertain writes and teardown. Public serial sessions use observe/propose/wait and are outside the negotiated GUI run route policy. |
| Passive profiles and hover canaries | `src/run_executor.rs::Report::record_shadow` can record shadow votes. V1 raster evidence uses post-input paint. `src/cdp.rs::h1` probes hover inertness. `src/cdp.rs::c1` samples a same-node control latch after trusted click. G1 uses masked Program raster feedback in private overlay evaluation. | PH1 and PC1 are off by default. PG1 release settlement remains off. SH0/AUDSH0 join independent oracle, trace and custody in Lab. S1, H0, H2 and H3 are private canary profiles. Passive votes, private canary mechanics and live Chrome fixture witnesses supply no public route or promotion evidence. |
| Lab timing and end-to-end comparisons | R16 consumes installed identity, announced A/A and AB/BA measurements, independent per-step readback and custody. E2E1/AUDE2E1 compare scripted, individual MCP and grouped MCP arms. E2E2 adds live driver and independent GTK/profile witness adapters. The companion Lab map names their entry points. | These are Lab fixtures and runner checks. Live paired model, signed-in, timed throughput and full exact-pair qualification are AUSENTE. Grouped B2 requires native chaining. The current discovery contract reserves chain fields. |

## Edges

- [Live wire contracts](contracts/wire.py) define binding and frame identity, settlement and paint replay.
- [Control](contracts/control-v2.schema.json), [launch](contracts/launch-v1.schema.json) and [decision](contracts/decision-v1.schema.json) schemas route through `coordinator.py::SessionActor.dispatch` and `control.py::RequestStore.claim_observation`.
- Program input crosses `computer_use.py::exchange_proposal`, `bindings/src/lib.rs::Client::proposal` and `src/authority.rs::Job::run` to `effects.py::verification_result`. Browser input crosses `bindings/src/lib.rs::Session::browser_input` and `src/authority.rs::Binding::browser_input` to CDP.
- Runtime identity follows the release manifest, installed interpreter and dependencies, native extension and host binary. [Install digests](docs/AGENT_INSTALL.md#bootstrap-once) · [Lab pin](docs/RUNBOOK.md#release-qualification)

## Findings

Task-free MCP echoes `pace` and `risk_ceiling`. A generic private Browser launch can lack owned input. Task-free launches provide no viewer for human return. Unknown delivery fences input. Explicit clipboard actions remain deferred. Source checks and cited historical receipts cover their named cases. Installed concurrent display qualification and current full exact-pair release evidence remain AUSENTE.

`standpoint run --task-file` remains the CLI entry for native attachment and recorded editor invocations. The marked inventory comes from [the tool map](contracts/tool-map.v1.json). Installed smoke compares the active registry and native gesture inventory with that source.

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
