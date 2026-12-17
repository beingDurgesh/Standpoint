# Standpoint truth map

[README](README.md) covers support, [Agent installation](docs/AGENT_INSTALL.md) covers standalone setup, and the [Runbook](docs/RUNBOOK.md) covers operations. Bare Python coordinates start at `standpoint/`. This map follows the `0.0.22` release [CITED] and includes integrated HV008. Installed witnesses apply to their named builds. Match `lab.lock` for exact-release qualification and use Lab's LAB_MAP.md to locate the fixtures and accepted evidence.

## Promises

| Surface | Owning implementation | Evidence and limits |
|---|---|---|
| MCP dispatch, capabilities and remedies | `protocol.py::OperationRegistry._normalize` validates requests. `control.py::Dispatcher._dispatch` and `coordinator.py::TransportCoordinator._dispatch` bind and replay them. `coordinator.py::TransportCoordinator._capabilities` projects active lanes, blockers and map digest. `control.py::project_reply_remedy` and `control.py::serve_cli` project recovery and redacted validation details. | Installed registry discovery at `51412fe` [CITED]. GTCX, CAPREMEDY, ISS35 and AUDISS35 cover typed refusals, active-session limit recovery, raw/MCP schema paths and zero-dispatch parity. Installed AUDISS35 overlay evidence includes the MCP-only `result.run` split. |
| MCP reply timing | `mcp.py::_tool_reply` and `mcp.py::_native_reply_spans` join exclusive Python/native spans through content encoding. `mcp.py::_timing_buckets` accounts for queueing and overlap. | PERF3 includes a planted delay. D54TIM1 attributes non-native Browser successor work to `dispatch_breakdown.successor_projection` when requested. TIM2/TIM3 bind Lab captures to the MCP build revision, wheel, runtime and release artifacts. Reply stages, client wall and native Run timing measure separate intervals. Throughput needs independently verified effects over a declared window. [Timing](docs/RUNBOOK.md#mcp-reply-timing) |
| Program and Browser discovery | `discovery.py::ProgramInventory.list` and `discovery.py::BrowserInventory.list` scope cursors to their query. `src/environment.rs::program_roots` admits trusted executables. `bindings/src/lib.rs::browser_profile_metadata` reads Chrome metadata. | Installed gedit discovery at `fda5f98` and generated Chrome metadata at `089650b` [CITED]. GAMES1 (`cc797a3`) covers trusted game discovery, open, click and close plus executable-root refusals. Live pagination remains open. |
| Session open and display custody | `coordinator.py::SessionActor.open` binds host, display, caller and epochs. `session.py::_reserve_display` checks the range and X11 sockets. `src/ipc.rs::handle_queued` applies the cutoff and rollback reserve via `src/authority.rs::with_open_budget` to `OpenProgram`, `OpenOwnedBrowser` and launch-mode `ProfileOpen`. `src/environment.rs::Owned::open_program` and `src/environment.rs::Owned::open_owned_browser` own native MCP opens. `src/authority.rs::open_fault` preserves launch and rollback detail, and `src/environment.rs::Owned::blocks_display` guards display reuse while cleanup is retryable. | Installed gedit at `fda5f98`, Browser seed clone at `51412fe`, and fresh and generated-clone Chrome at `089650b` [CITED]. AUDISS39 covers cutoff before spawn, after spawn and after readiness. HV012 fixtures cover expiry in discovery/proxy startup and legacy rollback under a separate cleanup budget. Current installed and hosted x86 qualification for HV012 is AUSENTE. |
| Fresh Chrome on GPU-less hosted x86_64 | `src/profile.rs::fresh_renderer_policy` selects verified packaged SwiftShader or the GPU-disabled fallback. `src/profile.rs::swiftshader_bundle` validates the library and manifest. `src/cdp.rs::software_renderer_args` adds SwiftShader or `--disable-gpu` for eligible fresh X11 launches and preserves explicit renderer switches. `src/cdp.rs::ProfilePort::pipe` keeps GPU diagnostics separate from primary CDP RPCs. | X86G hosted smoke at `f78cf6e` passed against contemporaneous `main` controls with sanitized renderer and hover diagnostics [CITED]. X86C covers the earlier hosted pre-hover ACK failure. A current hosted receipt is AUSENTE. Renderer selection alone leaves latency bounds and click effects unproved. |
| Close, EOF and human return | `coordinator.py::SessionActor.request_close` binds current and eligible preceding contexts. `coordinator.py::TransportCoordinator._shutdown` fences new input with `connection_closing` and retains sessions, contexts, journal/WAL and evidence until actors and calls drain and the sweep succeeds. `src/environment.rs::Owned::close_owned` and `coordinator.py::_browser_close_summary` join native and resident results. `coordinator.py::SessionActor.resume` requires human return and known delivery when fenced. | Historical installed `CLOSED` and EOF with `owned_objects_absent=true` at `fda5f98` and clone cleanup at `089650b` [CITED]. HV002 fixtures cover bounded retry, failed sweep and unproved/exceptional actor shutdown. D60MCP covers exact replay and fresh-ID retry after `CLEANUP_UNPROVED`. ISS29/AUDISS29 cover optional `close_method` (`graceful` or `group_drain`) and `close_phases` (`profile_idle_after_notify`, `profile_idle_after_owner_term`, `group_term_grace`, `resident_exit`) with `elapsed_ns` and `outcome`. EOF needs process exit and custody evidence. Installed human return and current close-phase qualification are AUSENTE. |
| Observation, raster and OCR | `src/cdp.rs::ProfilePort::first_paint_pending` and `src/authority.rs::Binding::capture` join the stylesheet and capture witnesses. `coordinator.py::SessionActor.observe` publishes `observation.py::public_observation` and can recapture within the deadline. `observation.py::_ocr` projects validated line boxes and `observation.py::_label_retained_marks` batches label crops. | ISS71 exercises `browser_first_paint_pending` on open and observe, compact toolbar marks and click offers, and painted-empty, modal and tight-budget controls. Installed gedit AT-SPI and Chrome raster/CDP at `fda5f98`, `51412fe` and `089650b` [CITED]. I9 and AUDISS41 cover language selection, TSV, cache and deadline behavior. Spanish audit accuracy and requested descriptions remain open. |
| Program semantic actions | `program.py::_execute_edit` binds the focused editable and `src/atspi.rs::Editable::proves_insert` verifies text and caret. `src/authority.rs::Visual::execute_visual` rechecks receiver and geometry. `src/x11.rs::modal` uses the grabbed inventory to exclude a vanished unrelated sibling while refusing changes to the candidate, ancestry or active focus. | Installed editor insertion at `fda5f98` and bootstrap save/readback [CITED]. DMOA (`3ef55d5`) covers Calc SUM, stale editable and visual fallback. HV004 covers disappearing siblings and typed refusals. Installed Calc and semantic-click qualification remain open. |
| Owned Browser actions | `coordinator.py::OwnedBrowser.execute` resolves the current target. `src/cdp.rs::ProfilePort::owned_input` binds the document, hit-tests and verifies focus or replacement before `coordinator.py::SessionActor._browser_settlement` checks the successor. | Installed clicks and stale refusal at `51412fe` and `089650b` [CITED]. CLK3 (`eaa70d5`) and X86E/X86G cover pointer landing and cold hover. DMOB (`697db7a`) covers field readback and owned autocomplete. AUDISS35 covers typed zero-dispatch rejection. Signed-in account actions remain AUSENTE. |
| Browser single-select and submit | `observation.py::public_target` publishes `targets[].select` with the current label/value, bounded options and omission markers. `src/cdp.rs::ProfilePort::select_input` focuses or selects by exact label/value or navigation key. `src/cdp.rs::ProfilePort::handled_select_submit` witnesses a trusted default-prevented submit on a form with native selects. | BS1 live fixtures cover value readback and `input` plus `change`, invalid choices and stale receivers before dispatch, and `UNPROVED` for a reverted value. `Target.select` in the formal [observation schema](contracts/observation-v1.schema.json) is AUSENTE. |
| Browser tooltip, navigation and modal custody | `src/cdp.rs::OwnedSurface::guard_type` waits within the action budget for an overlapping same-process Chrome tooltip. `src/cdp.rs::ProfilePort::recheck_after_tooltip` refreshes the field witness before typing. `src/cdp.rs::ProfilePort::dispatch_watched_tab_input` requires consecutive equal document proofs for the selected tab and reply loader with an unchanged tab inventory. `src/cdp.rs::Port::dialog_event` preserves a bound modal on duplicate opening. | BT1 reports `poll_wait` and `SETTLED` for the transient tooltip fixture. Persistent overlap yields `REFUSED`, `browser_tooltip_overlap`, `not_sent` and zero dispatches [CITED]. Foreign or untyped popups refuse before input. AUDISS45 checks loader and owner negatives. AUDHV003 rejects duplicate openings with `invalid_cdp_reply` and withholds handle ACK settlement on `js_dialog_identity_unresolved`. |
| Visual gestures and keys | `coordinator.py::SessionActor.propose` checks frame and point, `src/authority.rs::visual_gesture` dispatches and `coordinator.py::SessionActor._raster_effect` verifies change. `src/authority.rs::ProgramEdit::joined_raster_input` checks raster readiness. `src/x11.rs::HoverDamage` bounds teardown, retiring the X11 connection when buffered input or ambiguous cleanup makes destroy unsafe. | GEST1/DMOK (`ba46da4`) exercise GTK, Chrome, Calculator, terminal and Blender. AUDISS11 covers offer revocation and drawable fallback. ISS56/ISS58 keep unproved canvas effects `UNPROVED` and cover staged cancellation. HV005 uses an independent XRes census including omitted-destroy and buffered-motion contrasts. Current installed gesture and hosted HV005 qualification remain open. |
| Wait and recovery | `coordinator.py::SessionActor.verify` reports pending and `coordinator.py::SessionActor._rejoin` recovers delivery. `coordinator.py::TransportCoordinator._accepted` journals a delivered `SETTLED` or `UNPROVED` if projection misses the owner deadline. `coordinator.py::_ProposalReady` retains that deadline across duplicates. `coordinator.py::TransportCoordinator._run_tracked` retires the late provisional successor frame. `coordinator.py::TransportCoordinator._draining_outcome` lets a bound `wait_verify` replay the recorded terminal during projection drain. | HV008 exercises terminal `SETTLED`/`UNPROVED` replay, stale authority, and withheld context on close or shutdown. An exhausted revalidation may offer guarded close. ISS40 covers expired projection with proof retained. D60MCP covers recovery without redispatch. Installed replayed `SETTLED` at `fda5f98` [CITED]. |
| Chrome profile and keyring | `src/profile.rs::Candidate::lease` protects the idle legacy root. `src/profile.rs::Candidate::copy_owned_to` reserves Chrome readiness time before staging the owned copy. `src/environment.rs::Owned::secrets_route` scopes Secret Service for account clones and supports opt-out. | Installed seed and generated clone copy, churn, refusal and cleanup at `51412fe` and `089650b` [CITED]. Disposable cookie/keyring fixtures cover scoping and removal. HV012 covers copy expiry and proxy retirement at the open cutoff. Installed legacy lease and live signed-in effects remain open. |
| Prepared VM custody | `discovery.py::PreparedVmInventory` reads `prepared_vm.py::PreparedVmRegistry` records. The registry checks asset and launcher pins, reserves the guest and matches console ownership. | Fixtures cover bad pins, a foreign listener and rollback. Installed prepared guest boot remains open. |
| Prepared serial VM | `prepared_vm.py::PreparedVmRegistry.reserve` selects the PTY owner before launch. `coordinator.py::SerialVmActor._observe` publishes bounded `text_screen`. For single proposals `coordinator.py::SerialVmActor._execute_serial` uses the selected native session or the legacy allocation uses `prepared_vm.py::_SerialConsole.perform`. Both join at `coordinator.py::SerialVmActor._settle_serial`. | QEMU replay, Firecracker admission, dual-reader refusal, wrong assets and live-group cleanup contrasts are fixtures. The external adapted x86_64 QEMU audit saw `INPUT_UNCERTAIN`. Native installed serial poweroff remains open. |
| Graphical VM and saved console | `mcp.py::EndpointControl.dispatch_mcp` binds the provisioned endpoint. `src/ipc.rs::endpoint_dispatch` checks selector and run. `src/vm.rs::Viewer::deliver` requires a guest acknowledgement and changed-region digest. | Prepared and saved-console fixtures cover custody and replay. Installed guest effect and CLI qualification remain open. Detach proves viewer removal. Guest liveness requires its own check. |
| CLI and resident | `cli.py::_serve_control` selects `mcp.py::serve` or `control.py::serve_cli`. `control.py::BoundControl._window` checks viewer and lease. `cli.py::_profile_request` and `cli.py::_endpoint_request` route host and endpoint commands. `cli.py::_doctor` holds checked directory handles across private scratch and resident startup. | Installed task-free MCP at `fda5f98` [CITED]. AUDHV001 covers paired native resident startup, directory replacement refusal with path-free diagnostics and deep socket relocation. Installed-wheel doctor, task-bound and Host qualification remain open. |
| Native attachment and outcome readback | `cli.py::_run_attached` handles native attachments. `bindings/src/grounding.rs::Preparation::decode_live` rechecks publication. `goal_readback.py::browser_readback`, `goal_readback.py::editor_readback` and `outcome.py::editor_evidence` bind application effects to independent output. | Mock-host fixtures cover decision preparation, rejoin and readback after cleanup. Installed resident attachment qualification remains open. |
| Capture, peer and viewer identity | `src/authority.rs::Binding::sample_frame` samples X11. `src/ipc.rs::receive` checks identity, extent and digest. `src/ipc.rs::authenticate_with` checks the pinned peer. `src/bin/standpoint-viewer.rs::qualify` checks visible geometry. `measurement.py::movement_join` joins frame references and clocks. | Fixtures cover extent, pinned-peer swaps, covered paint and closed measurement streams. Independent installed peer, viewer paint and positive `useful_bytes` joins remain open. |
| Install and release | `install/linux/wheel_backend.py` checks tracked inventory, members and RECORD. `install/linux/release.py::manifest` pins the native generation. `src/bin/standpoint-install.rs::verify_artifacts` and `runtime_identity.py::admit_native_runtime` verify artifact and runtime identity. | Matching runtime admitted and altered runtime refused at `51412fe` [CITED]. ISS36/ISS36B cover installed diagnostics. REL22 records `standpoint-0.0.22-cp312-cp312-linux_aarch64.whl`, verified RECORD and MCP initialize version/revision on `952d6b5` [CITED]. Current full exact-pair qualification and the previous x86_64 provisioning fix are AUSENTE. [Release qualification](docs/RUNBOOK.md#release-qualification) |

## Bounded runs over MCP

`coordinator.py::TransportCoordinator.enable_mcp_run` probes the selected installed host. `protocol.py::negotiated_run` joins the build revision, tool-map digest, generated input schema and native route policy before `coordinator.py::_FacadeRegistry.set_run` publishes `standpoint_run` and capabilities `result.run` together. This is the dynamic MCP Profile D variant. Its request modes are `execute` and `rejoin`, with cancellation carried by MCP. Raw control, resident profiles and endpoint MCP have their own inventories. A mismatch withdraws the variant. Chain fields remain reserved. [Run operations](docs/RUNBOOK.md#run-a-bounded-plan) · [Run schema](contracts/standpoint-run-v1.schema.json)

| Component | Owning implementation | Evidence and limits |
|---|---|---|
| Execute, cancel and rejoin | `coordinator.py::TransportCoordinator._dispatch_run` binds execute to opaque context and retained native frame. `coordinator.py::TransportCoordinator._run_native` rechecks custody, binds the request to cancellation and rejoins the existing claim. `src/ipc.rs::pinned_run_capabilities` probes the authenticated branch. | R13/AUDR13 exercise authenticated sealed bodies, swapped bindings and priority cancellation. R14/AUDR14 exercise discovery withdrawal, stale grants, pre-Start cleanup and lost reply. The R14 reviewer installed Browser case on writer build `93f4476` recorded `PASSED`, matching Chrome readback, `verified_prefix=3`, `dispatch_count=[1,1,0]`, `run_body_changed` and `CLOSED` with `owned_objects_absent=true` [CITED]. Full installed run qualification and throughput are AUSENTE. |
| GUI route admission | `src/ipc.rs::run_policy` advertises `atspi`, `cdp` and `visual`. `src/run_protocol.rs::admit` binds current observation, route, locator, expectation and deadlines. Semantic ID and relation locators support click/key with state proof and type with value proof. CDP click/key also admit document proof. Graphical point and match locators admit click_at, right_click, scroll, type or key with region proof. Read checkpoints have their own predicates. | R01/AUDR01 prove schema/native admission and receipt parity. R11/R12 live private fixtures exercise representative CDP, GTK, and raster paths including matches and relations. Admission alone authorizes an attempt. A route can stop on `UNPROVED`, stale binding, unsupported action or uncertain delivery. |
| Grounding and GUI execution | `src/run_executor.rs::RunJob::execute` queues and grounds steps. `src/run_grounding.rs::Template::find` matches live bytes and `src/run_ax.rs::Reader::read` reads the bound application. `src/cdp.rs::ProfilePort::run_edit_on` owns semantic edits and `src/authority.rs::StagedRasterClick` prepares raster hover. | R08/R11/R12/RS2 cover live CDP and AT-SPI semantic plans, capture reuse and raster proof. AUDR12 measures proof stability, leaves an interrupted wait unobserved, and fences interrupted Program and Browser transitions after ACK while preserving ACK and dispatch count. Inert hover and unsupported paint can remain `UNPROVED`. Full installed route-matrix evidence is AUSENTE. |
| Durable prefix and reactor | `src/run_journal.rs::Ledger::admit_run` claims plan and scope. `src/run_journal.rs::Run::step` records intent before input and syncs terminal proof before advancing. `src/run_journal.rs::Run::step_with_next` can join an eligible terminal and exact next intent. `src/run_reactor.rs::Owner::queue` serializes writers and `src/run_reactor.rs::PendingInput::send` rechecks authority. | R04/R05/AUDR05 cover partial prefix, missing terminal, cancel and uncertain writes. HV006 refuses excess callers. AUDHV007 and R18 cover legacy replay, bounded reservation, paired sync and crash fencing in storage and warm CDP fixtures. Public input chain fields remain reserved. Installed throughput is AUSENTE. |
| Prepared serial plans | `coordinator.py::TransportCoordinator._project_run_routes` lists eligible session IDs after `src/ipc.rs::SerialSession::status` checks the native holder. `src/run_serial.rs::Serial::snapshot` binds a grant. `src/ipc.rs::SerialSession::execute` drives `src/run_serial.rs::SerialExecutor::execute` and rejoins the journal. `src/run_serial.rs::Serial::close` verifies guest and PTY removal. | R15/AUDGR15 cover invalid proof, uncertain writes and teardown. AUDHV006 covers `queue_overflow` with proved guest settlement preserved, later readmission and real reply-loss fencing, and checks that `src/run_serial.rs::Serial::ticket` refuses excess callers locally. R17 Lab `SerialRouteTests` exercises stdio discovery, nonce proofs, replay, cancellation and EOF with a paired extension. Lab supplies the installation metadata and GUI probe peer. Installed KVM qualification is AUSENTE. |
| Passive profiles and hover canaries | `src/run_executor.rs::Report::record_shadow` records passive votes. `V1` checks digest visibility after acknowledged nonvisual input. `src/cdp.rs::h1` probes hover and `src/cdp.rs::c1` samples a control latch. `src/authority.rs::canvas` and `src/x11.rs::canvas` host the private H3 calibration. | PH1 and PC1 default off. PG1 release settlement remains off. SH0/AUDSH0 join independent oracle, trace and custody. S1/H0/H2/H3 are private. PH3/AUDPH3 exercise click-point calibration and serial fallback, including point-local late paint that leaves an inert click unproved. The public `v1` visual policy still requires input-bound proof. Canary timing and votes cover their fixture, with release promotion AUSENTE. |
| Lab timing and end-to-end comparisons | R16 consumes installed identity, announced A/A and AB/BA measurements, independent per-step readback and custody. E2E1/AUDE2E1 compare scripted, individual MCP and grouped MCP arms. E2E2 adds live driver and independent GTK/profile witness adapters. | E2E4 preserves the proved B2 prefix on Product failure. Calculator grouped initially `STOPPED` on `UNPROVED`. Its live rerun passed every arm with 4/4 verified inputs [CITED]. BS1 source-build scripted and single B2 arms reached 7/7 [CITED]. Grouped B2 remains `SKIPPED` until the route supports the required chaining. Signed-in effects, paired throughput qualification and full installed exact-pair qualification are AUSENTE. See Lab's bench/e2e/E2E4.md and LAB_MAP.md. |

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
