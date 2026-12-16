# Standpoint truth map

Start with [README](README.md) for support, [Agent installation](docs/AGENT_INSTALL.md) for a standalone install, and the [Runbook](docs/RUNBOOK.md) for operations. Source coordinates refer to the current checkout. Bare Python filenames start at `standpoint/`. Historical installed witnesses apply to their cited builds. Fixture evidence includes real apps with disposable inputs. Use the exact Product revision and its `lab.lock` to locate paired qualification. [Release qualification](docs/RUNBOOK.md#release-qualification)

## Promises

| Surface | Owning implementation | Evidence and limits |
|---|---|---|
| MCP dispatch and capabilities | `protocol.py::OperationRegistry._normalize` validates the request. `control.py::Dispatcher._dispatch` and `coordinator.py::TransportCoordinator._dispatch` bind and replay it. `coordinator.py::TransportCoordinator._capabilities` projects the active lanes, blockers and map digest. | Installed registry discovery at `51412fe`. Fixture tests exercise compact and detailed capabilities plus raw, MCP and alias replay. |
| MCP reply timing | `mcp.py::_tool_reply` and `mcp.py::_native_reply_spans` join exclusive Python and native stages through content encoding. | PERF3 fixture attribution, including a planted delay, and live source Browser and gedit cases. [Timing](docs/RUNBOOK.md#mcp-reply-timing) |
| Program and Browser discovery | `discovery.py::ProgramInventory.list` and `discovery.py::BrowserInventory.list` scope cursors to their query. `src/environment.rs::program_roots` admits trusted executables. `bindings/src/lib.rs::browser_profile_metadata` reads Chrome metadata. | Installed gedit discovery at `fda5f98` and generated Chrome metadata at `089650b`. GAMES1 (accepted `cc797a3`) covers trusted `/usr/games` discovery, open, click and close for GNOME Mines and native root refusals. Live pagination remains open. |
| Session open and display custody | `coordinator.py::SessionActor.open` binds host, display, caller and epochs. `program.py::open_program` and `coordinator.py::open_browser` enter `src/environment.rs::Owned::open_program` or `src/environment.rs::Owned::open_owned_browser`. `session.py::_reserve_display` checks the range, abstract socket and X11 paths. | Installed gedit at `fda5f98`, browser seed clone at `51412fe`, and fresh and cloned Chrome at `089650b`. Display-range fixtures cover contention and exhaustion. Generic browsers can lack owned input. |
| Close, EOF and human return | `protocol.py::OperationRegistry.from_mcp` resolves close input. `coordinator.py::SessionActor.admits` checks the current lease, an eligible published lease or the immediately preceding close lease, and matches the recorded context on repeat closes. `coordinator.py::SessionActor.request_close` records that context and marks the actor closing. `coordinator.py::SessionActor.close` and `coordinator.py::TransportCoordinator._shutdown` prove removal or retain custody with `CLEANUP_UNPROVED`. `coordinator.py::SessionActor.resume` requires human return and known delivery when fenced. | Installed `CLOSED` and EOF with `owned_objects_absent=true` at `fda5f98`, clone cleanup at `089650b`. Fixtures cover nested and caller-bound opaque close contexts, expiry and preceding-lease recovery, and human return. Installed human return remains open. |
| Observation, raster and OCR | `coordinator.py::SessionActor.observe` publishes `observation.py::public_observation`. `observation.py::_ocr` projects validated line boxes and text. `src/vision.rs::Crop::ocr_blocks_bounded` runs bounded Tesseract. Compact views with CDP or AT-SPI targets label retained visual marks on request. Views without semantic targets label marks by default. `observation.py::_label_retained_marks` sends retained marks to `src/vision.rs::Raster::label_mark_indices_bounded` for batch labeling. | Installed gedit AT-SPI and Chrome raster/CDP at `fda5f98`, `51412fe` and `089650b`. I9 fixtures cover OCR language selection, validated blocks and live sparse text. Spanish audit accuracy and requested descriptions remain open. |
| Program semantic actions | `program.py::_execute_edit` binds the focused editable. `src/authority.rs::Visual::execute_visual` rechecks receiver and geometry. `src/atspi.rs::Editable::proves_insert` verifies text and caret. Semantic clicks recheck owned-window or modal targets. | Installed gedit insertion at `fda5f98`. Installed bootstrap has independent gedit save/readback. DMOA (accepted `3ef55d5`) covers Calc cell input, SUM readback, stale-editable refusal and scoped visual fallback. Installed semantic Program clicks and Calc qualification remain open. |
| Owned Browser actions | `coordinator.py::OwnedBrowser.execute` resolves the current target. `src/cdp.rs::ProfilePort::owned_input` binds the document, hit-tests and verifies focus or replacement before `coordinator.py::SessionActor._browser_settlement` checks the successor. | Installed clicks and stale refusal at `51412fe` and `089650b`. CLK3 (accepted `eaa70d5`) fixtures prove pointer landing and stable geometry before press. DMOB (accepted `697db7a`) fixtures prove field-value readback with owned autocomplete and unobstructing tooltips and refuse covering popups, foreign frames and separate popup windows. Signed-in account actions remain open. |
| Visual gestures and keys | `coordinator.py::SessionActor.propose` checks the frame and point, `src/authority.rs::visual_gesture` dispatches and `coordinator.py::SessionActor._raster_effect` verifies the change. | GEST1 disposable GTK and Chrome cases cover gestures and Unicode. DMOK (accepted `ba46da4`) covers Calculator multiply, terminal Enter and Blender numpad rotation, caret-only no-op `UNPROVED` and invalid-key `-32602`. Installed visual gesture qualification remains open. |
| Wait and recovery | `coordinator.py::SessionActor.verify` reports pending, attempts `coordinator.py::SessionActor._rejoin` for unknown delivery and strips superseded context. | Installed replayed `SETTLED` at `fda5f98`. Fixtures cover late terminals and recovery without redispatch. [Short waits](docs/RUNBOOK.md#browser-and-program-sessions) |
| Chrome profile and keyring | `src/profile.rs::Candidate::lease` protects the legacy idle root and `src/profile.rs::Candidate::copy_to` copies into the owned profile. `src/environment.rs::Owned::secrets_route` scopes Secret Service for account clones and supports opt-out. | Installed seed and generated clone copy, churn, refusal and cleanup at `51412fe` and `089650b`. Disposable cookie and keyring fixtures cover scoping and removal. Installed legacy lease and real-account effects remain open. |
| Prepared VM custody | `discovery.py::PreparedVmInventory` reads `prepared_vm.py::PreparedVmRegistry` records. The registry checks asset and launcher pins, reserves the guest and matches console ownership. | Fixtures cover bad pins, a foreign listener and rollback. Installed prepared guest boot remains open. |
| Prepared serial VM | `coordinator.py::SerialVmActor._observe` publishes bounded `text_screen`. `prepared_vm.py::_SerialConsole` performs the nonce-bound exchange and advances the sequence. `coordinator.py::SerialVmActor._settle_serial` verifies the serial effect when the proof sequence exceeds the proposal sequence. `prepared_vm.py::_SerialConsole._poweroff_effect` requires clean reaping for Ctrl+D poweroff. | Native QEMU profile, serial replay and stuck/nonzero-exit contrasts are fixtures. Firecracker admission and cleanup are fixtures. The external adapted x86_64 QEMU audit saw `INPUT_UNCERTAIN`. Native installed serial poweroff remains open. |
| Graphical VM and saved console | `mcp.py::EndpointControl.dispatch_mcp` binds the provisioned endpoint. `src/ipc.rs::endpoint_dispatch` checks selector and run. `src/vm.rs::Viewer::deliver` requires a guest acknowledgement and a changed-region digest. | Prepared graphical and saved-console fixtures cover custody and replay. Installed guest effect and CLI qualification remain open. Detach proves viewer removal. Guest liveness requires its own check. |
| CLI and resident | `cli.py::_serve_control` selects `mcp.py::serve` or `control.py::serve_cli`. `control.py::BoundControl._window` checks viewer and lease for summon/dismiss. `cli.py::_profile_request` and `cli.py::_endpoint_request` route host and endpoint commands. | Installed task-free MCP at `fda5f98`. Recorded resident editor and viewer controls have fixtures. `cli.py::_resident_doctor`, task-bound and Host qualification remain open. |
| Native attachment and outcome readback | `cli.py::_run_attached` handles native attachments. `bindings/src/grounding.rs::Preparation::decode_live` rechecks publication. `goal_readback.py::browser_readback` and `goal_readback.py::editor_readback` bind effects to independent output. `outcome.py::editor_evidence` records resident editor readback after verified cleanup. | Mock-host fixtures cover decision preparation, rejoin and readback. Live installed resident attachment qualification remains open. |
| Capture, peer and viewer identity | `src/authority.rs::Binding::sample_frame` samples the X11 source. `src/ipc.rs::receive` checks identity, extent and digest. `src/ipc.rs::authenticate_with` checks pinned peer identity. `src/bin/standpoint-viewer.rs::qualify` checks visible geometry. `measurement.py::movement_join` joins frame references and clocks. | Fixtures cover extent, pinned-peer swaps, covered paint and closed measurement streams. Independent installed peer, viewer paint and positive `useful_bytes` joins remain open. |
| Install and release | `install/linux/wheel_backend.py` checks tracked inventory, wheel members and RECORD. The current wheel carries the Linux attachment profile. `install/linux/release.py::manifest` pins the native generation. `src/bin/standpoint-install.rs::verify_artifacts` and `runtime_identity.py::admit_native_runtime` verify artifact and runtime identity. | Matching revision admitted and altered runtime refused at `51412fe`. Bootstrap acceptance covers installed gedit save and cleanup. Full hosted qualification requires the exact artifacts and report. [Smoke](README.md#smoke-test) |

## Internal run groundwork

`coordinator.py::TransportCoordinator.enable_mcp_run` checks the selected installation and probes a pinned host. `protocol.py::negotiated_run` checks the build, map digest, input schema and native capabilities before `coordinator.py::_FacadeRegistry.set_run` registers the dynamic MCP tool. Other profiles and raw control retain their own inventories. Full installed run qualification and throughput are AUSENTE.

| Component | What the source computes | Evidence and limits |
|---|---|---|
| Dynamic MCP runs | `coordinator.py::TransportCoordinator._dispatch_run` binds execute to the observation token and retained native frame. `coordinator.py::TransportCoordinator._run_native` binds cancellation to the negotiated call, rechecks custody before execution and rejoins the original journal. | R14 fixtures cover withdrawal on build, map or branch mismatch, stale grants, cancellation, lost replies and rejoin without repeat input. [Run and recover](docs/RUNBOOK.md#run-a-bounded-plan) |
| Protocol | `admit` decodes the plan, binds it to a live observation and checks the effective route, targets, predicates and deadlines. Rejoin returns the existing claim scoped to the binding and run ID. `src/run_protocol.rs:611` | R01 and AUDR01 cover schema parity, proof progression, changed bodies and foreign rejoin. [Run schema](contracts/standpoint-run-v1.schema.json) |
| Durable journal | `Ledger::admit_run` durably claims the plan and scope. `Run::step` records intent before input and syncs the terminal before advancing the prefix. Replay fences unresolved input. `src/run_journal.rs:284` · `src/run_journal.rs:456` | R04 fixture cases cover a spent context, duplicate run, partial prefix and an intent without a terminal. |
| Reactor | `Owner::queue` serializes writers with bounded deadlines. `StepWindow::observe` joins a probe to its event watermark. `PendingInput::send` rechecks authority at the write boundary. `StepExecutor` defines the transport adapter contract. `src/run_reactor.rs:191` · `src/run_reactor.rs:559` · `src/run_reactor.rs:705` · `src/run_reactor.rs:755` | R05 and AUDR05 exercise queue bounds, cancellation, stale events, reader churn and uncertain writes. |
| Serial VM adapter | `Serial::snapshot` publishes a holder-bound text view. `SerialExecutor::execute` joins nonce-bound guest proof to the journal. `Serial::close` checks guest and PTY removal. `src/run_serial.rs:853` · `src/run_serial.rs:1066` · `src/run_serial.rs:1200` | R15 and AUDGR15 cover the internal adapter, including invalid proof, uncertain writes and teardown. Public prepared serial VM sessions use the Python actor above. |
| Program accessibility | `Reader::read` reads bounded AT-SPI state from the authenticated app and window. `Reader::watch` scopes wake events. `Watch::round_trip` checks app liveness. `src/run_ax.rs:1041` · `src/run_ax.rs:1054` · `src/run_ax.rs:1337` | R08 and AUDR08 cover source GTK and Calculator reads and focus and window refusal. Installed-pair evidence is AUSENTE. |
| CDP and X11 hooks | `ProfilePort` joins document-scoped hover, liveness and edit proof. X11 scopes DAMAGE hover wakeups and checks window liveness through `_NET_WM_PING`. `StagedRasterClick` and `RasterComparator` supply raster hover and comparison hooks. `src/cdp.rs:2952` · `src/cdp.rs:2973` · `src/cdp.rs:5361` · `src/x11.rs:1504` · `src/x11.rs:2078` · `src/authority.rs:7416` · `src/authority.rs:7517` | R06, R07 and R10 have fixture evidence. R10's inert-hover contrast is `UNPROVED`. The current visual proposal path exercises the conservative raster fallback. |
| MCP ingress | `_Call` captures the ingress clock, and `_Ingress` bounds queued messages and routes cancellation and disconnect. `_McpSession.dispatch` advertises the negotiated manifest. Dynamic run binds the original call to its negotiated IPC handle before Start. `standpoint/mcp.py:93` · `standpoint/mcp.py:208` · `standpoint/mcp.py:384` | R09 and AUDR09 cover active proposal cancellation, EOF and reply-ID reuse. R14 covers discovery and scoped run routing. |
| Lab measurement | The reaction scoreboard compares claimed settlements with independent offered-window hits. The timing and land runners join evidence to build, session and clock lineage. | R02, R03 and ML have Lab fixture evidence. See their entries in the Lab truth-map log. |

## Edges

- [Live wire contracts](contracts/wire.py) define binding and frame identity, settlement and paint replay.
- Admission runs from [control](contracts/control-v2.schema.json), [launch](contracts/launch-v1.schema.json) and [decision](contracts/decision-v1.schema.json) schemas through `coordinator.py::SessionActor.dispatch` to `control.py::RequestStore.claim_observation`.
- Program input crosses `computer_use.py::exchange_proposal` → `bindings/src/lib.rs::Client::proposal` → `src/authority.rs::Job::run` → `effects.py::verification_result`. Browser input crosses `bindings/src/lib.rs::Session::browser_input` → `src/authority.rs::Binding::browser_input` → CDP.
- Runtime identity follows the release manifest, installed interpreter and dependencies, native extension and host binary. Use [Agent installation](docs/AGENT_INSTALL.md#bootstrap-once) for digest requirements and [release qualification](docs/RUNBOOK.md#release-qualification) for the Lab pin.

## Findings

Private display allocator tests exercise reservations. Installed concurrent Xvfb opens within a configured range remain open. The live smoke's guest cases require approved assets.

Task-free MCP echoes `pace` and `risk_ceiling`. A generic private Browser launch can lack owned input, and task-free launches provide no viewer for human return. Unknown delivery fences input. Explicit clipboard actions remain deferred. The product pin resolves to its frozen Lab revision. Current full exact-pair qualification is absent. Historical runs are in the `lab:docs/EVIDENCE.md` at that pin. Accepted unit ownership is recorded in its successor integration history in `lab:docs/LOG.md`.

The marked inventory comes from [the tool map](contracts/tool-map.v1.json). The installed smoke compares the active registry and native gesture inventory with that source.

`standpoint run --task-file` remains the CLI entry for native attachment and recorded editor invocations. The internal run contract has its own admission path.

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
