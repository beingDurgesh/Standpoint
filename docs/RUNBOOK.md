# Operate Standpoint over MCP

Start the installed entry point with `mcp` and no task argument. Keep the same stdio connection for the sessions it owns. The client initializes MCP and reads `tools/list`. Use the advertised argument schema. The first text content item from `tools/call` is a JSON reply with `ok`, `code`, `result` and `evidence`. An observation can also carry PNG content. Inspect `code` and the result's delivery and effect fields even when `ok` is true. [MCP and CLI rows](../MAP.md#promises) · [Wire schema](../contracts/control-v2.schema.json)

## Browser and Program sessions

1. **List.** Call `standpoint_launch_list` with `kind: "browser"` or `kind: "program"` to discover launch candidates. Browser discovery by name can enumerate account-profile metadata. Use an explicit authorized disposable profile root as the browser query when checking profiles, or open a known Chrome executable directly in fresh mode. Continue a cursor with the same query on the same connection. Call `standpoint_session_list` for current sessions and states.
2. **Open.** Call `standpoint_session_open` with a `launch` object, `pace` and `risk_ceiling`. Use a fresh Chrome profile and `about:blank` for the first browser session, or a discovered editor as a Program `argv` for a disposable buffer. Wait for state `AGENT` and retain the whole returned `context`. Keep context and observations separate for each session. The task-free route echoes `pace` and `risk_ceiling`. [Launch schema](../contracts/launch-v1.schema.json) · [Known limits](../MAP.md#findings)
3. **Observe.** Expand the latest session `context` into the flat arguments to `standpoint_observe`. Request `include: ["targets", "structure"]` for action selection or add `"image"` for a visual check. Keep `result.observation_id` and choose from the displayed capabilities and targets. Observe again when focus or the document changes. An empty target list on a blank page is expected.
4. **Propose.** Call `standpoint_propose` with that session context, the current `observation_id` and a `decision` whose `observation` is the same ID. For an owned Chrome field click, use `action.kind: "click"` and the live target ID as `action.element_id`. Set `expectation` to `{"kind":"state_change","region":null}`. Supply the remaining required decision fields and nulls as defined in the schema. After focus settles, observe the focused editable field before typing. For Program input, use an advertised action on a current, focused target. [Decision schema](../contracts/decision-v1.schema.json) · [Program and Browser evidence](../MAP.md#promises)
5. **Verify.** Call `standpoint_wait_verify` with the context and observation ID used for the proposal plus its returned `proposal_id`. Give the verification operation its own request ID. Check the terminal result, delivery and effect. On `SETTLED`, read the resulting page field or visible buffer independently and use the returned `next_context` for the next observation. If a historical result omits `next_context`, resolve current session ownership before sending new input.
6. **Close.** Call `standpoint_session_close` with the latest session context and require `result.state: "CLOSED"`. On MCP EOF, check the process exit and, if available, the resident close receipt for `status: "closed"` and `owned_objects_absent: true`. When cleanup is unproved, keep custody and check the owned processes, private display, sockets and profile before reuse. [Session and verification evidence](../MAP.md#promises)

Use a fresh `request_id` and `dry_run: false` for each new operation. For `ACCEPTED` or pending work, repeat the same tool call with identical arguments and request ID, within a deadline. Use the same rule for a lost proposal reply. A spent observation cannot authorize a different proposal. [Replay and observation binding](../MAP.md#edges)

## Refusals and stalled calls

These rows cover the task-free MCP lifecycle. For launch and action failures, read `error_detail.stage` and `error_detail.reason` when supplied. [Registry and action paths](../MAP.md#promises) · [Launch and action implementation](../MAP.md#edges)

| Reply or symptom | Meaning and next action |
|---|---|
| JSON-RPC `-32602` | Invalid tool or argument shape. Refresh `tools/list` and correct the fields before trying again. |
| `REQUEST_ID_CONFLICT` | The ID already identifies a different request. Retrieve the original using its exact arguments, or use a fresh ID for a genuinely new operation. |
| `HOLD` | Work or a live-session check can still be pending. Poll the identical pending call within a deadline. Inspect session state if the deadline expires. |
| `NO_LEASE` | The request has no matching live session authority. Check the connection, context, epochs and state. Resume requires a recorded human return, with known delivery if fenced. |
| `STALE_FRAME` | The observation, target or window binding is no longer usable. Observe again and select a current target. |
| `UNSUPPORTED_CAPABILITY` | The route, action or target lacks the requested capability. Inspect the advertised actions and use a supported combination. For generic browser sessions, a private profile alone does not establish input. |
| `INVALID_BROWSER_QUERY`, `INVALID_CURSOR` | Repair the browser query using the live tool schema. Restart pagination on the original connection if query or inventory changed. |
| `profile_account_unavailable`, `profile_busy`, `profile_unavailable`, `profile_path_unproved`, `profile_replaced`, `profile_clone_overlap`, `metadata_limit` | Profile discovery could not bind or enumerate the selected source. Check the authorized root, its availability and its separation from runtime storage. Use a fresh profile if the task needs no source state. |
| `LAUNCH_INVENTORY_UNAVAILABLE` | Inventory lookup failed. Check the installed runtime and its discovery prerequisites, then list again. |
| `LAUNCH_NOT_FOUND`, `AMBIGUOUS_EXECUTABLE`, `EXECUTABLE_REPLACED` | Discovery could not identify a usable executable or its identity changed. Refresh discovery and select the intended executable by its listed identity or qualified path. |
| `LAUNCHER_EXITED`, `UNSUPPORTED_HANDOFF` | The process exited before binding or handed off to an unsupported owner. Check the launch details and use a launch that starts an owned process. |
| `AMBIGUOUS_WINDOW`, `WINDOW_UNPROVED` | The runtime could not bind a unique eligible window. Check the private display and use a launch that yields a single owned window. |
| `LAUNCH_FAILED` | Startup, display, profile or launch validation failed. Inspect the launch detail and the installed runtime. Retry after confirming cleanup of any allocation. |
| `CANCELLED`, `REFUSED` | The action was cancelled or the runtime refused it. Read delivery, effect and the terminal reason before deciding on another action. Use a fresh observation after correcting the cause. |
| `INPUT_UNCERTAIN`, `UNCERTAIN_OUTCOME` | Delivery or the outcome could not be established. Stop input, retrieve the original result, use `wait_verify` when a proposal ID exists and inspect actual application state. Never assign a new proposal ID to repeat the same input while its delivery remains unknown. |
| `CLEANUP_UNPROVED` | The owned objects could not be proved absent. Check the session's resources, retry close on the owning connection if available, and keep the failure open until absence is established. |

## Provisioned VM console

Use the [viewer setup and endpoint commands](../README.md#viewer-origin-for-vm-consoles) to verify the viewer origin, start an owned resident on a private X11 seat and select a saved VNC or SPICE record. The guest viewport bridge must be available. The resident's `endpoint-list` returns the handle and revision used with `endpoint-open` and `endpoint-mcp`. Retain the same add key when retrying the same `endpoint-add`.

- On that MCP connection, call `endpoint_status` and `endpoint_observe`. Use the current run, host, session, frame and target to submit `endpoint_propose` with a `cu.action/v1` guest decision and a new `proposal_id`. The current `guest_key` route accepts a printable ASCII byte.
- After a lost reply, call `endpoint_rejoin` with the original proposal on the same live binding. If it remains uncertain, stop input and check the guest separately. `viewer_not_ready` calls for checking the viewer and bridge. For `foreign_endpoint_binding`, `retired_session` or `stale_endpoint_revision`, refresh the saved record and live binding before any new input.
- Close MCP stdin and use `endpoint-detach` and `endpoint-status`. Require `live: null` for the saved record and check guest liveness separately. Installed guest effect and CLI qualification are open in the truth map. [VM evidence](../MAP.md#promises) · [Endpoint binding](../MAP.md#edges)

## Troubleshoot by symptom

- **MCP fails to initialize.** Run the installed `doctor` in the same private environment and check which interpreter or entry point the MCP configuration selects. Planner `disabled` is compatible with task-free MCP. [Install checks](INSTALL_GUIDED.md)
- **Window never becomes actionable.** Check the private Xvfb display and application discovery. Request fresh targets. Try a fresh Chrome profile and a page you control for browser input, or inspect focus and selection for a Program edit. [Launch and observation](../MAP.md#promises)
- **Effect missing after submission.** Inspect the terminal and compare the actual field or buffer with the expected change. Preserve the request ID, proposal ID, status and available evidence digest in a redacted report. [Report a problem](../README.md#report-a-problem)

The installed smoke reports contract mismatches per transport profile. An unmapped gesture needs an offered action or a reason in the map's `deferred` list. A `secret-scan` finding reports the relative artifact path and pattern name. Clone cleanup requires the observed clone to disappear after explicit close, EOF or SIGKILL.

After changing the tool map, use `python3 -IB tools/tool_map.py --emit map` and `python3 -IB tools/tool_map.py --emit runbook` to replace the marked blocks. Run `python3 -IB tools/tool_map.py --check` from the repository root to verify the generated bytes, source coordinates and runtime registry.

<!-- BEGIN TOOL MAP REFUSALS -->
`tools/list` supplies self-contained input schemas. Resolve `$ref` within each tool's schema. For `-32602`, use the reply's field path and `next_action`.

| Reply or symptom | Retryable | Next action |
|---|---|---|
| `-32602` | yes | Use the error path and expected input to repair the request. Refresh tools/list for the accepted forms. |
| `REQUEST_ID_CONFLICT` | yes | Look up the original with its exact arguments. Use a fresh ID only for new work. |
| `HOLD` | yes | Poll the original request within a deadline and inspect the owned session state. |
| `NO_LEASE` | no | Reestablish session authority on the owning connection. After a human return, resume with known delivery. |
| `STALE_FRAME` | yes | Observe again and select a current target, visual mark or point inside the frame. |
| `STALE_WINDOW` | yes | Observe again and select an index from the current Program windows. |
| `UNSUPPORTED_CAPABILITY` | no | Inspect current offers and choose a supported action and lane. |
| `INVALID_BROWSER_QUERY` | yes | Repair the browser query using the live schema. |
| `INVALID_CURSOR` | yes | Restart enumeration on the original connection with the requested scope. |
| `profile_account_unavailable` | no | Check the authorized profile root or open a fresh disposable profile. |
| `profile_busy` | yes | Check the authorized profile state and repeat discovery before cloning. |
| `profile_unavailable` | no | Verify that the authorized source profile still exists. |
| `profile_path_unproved` | no | Select an authorized root with a verifiable path. |
| `profile_replaced` | yes | Refresh the requested root and profile identity before cloning. |
| `profile_clone_overlap` | no | Separate the authorized source from the runtime storage. |
| `metadata_limit` | yes | Narrow profile discovery to an authorized root. |
| `LAUNCH_INVENTORY_UNAVAILABLE` | yes | Check the installed discovery runtime before listing again. |
| `LAUNCH_NOT_FOUND` | yes | Refresh discovery and select an available executable. |
| `AMBIGUOUS_EXECUTABLE` | yes | Select the intended executable by listed identity or qualified path. |
| `EXECUTABLE_REPLACED` | yes | Refresh discovery and verify the replacement before a new launch. |
| `LAUNCHER_EXITED` | yes | Inspect launch details and select a process that keeps an owned window. |
| `UNSUPPORTED_HANDOFF` | no | Use a launch route with an owned process and window. |
| `AMBIGUOUS_WINDOW` | yes | Use an isolated launch that yields a single eligible window. |
| `WINDOW_UNPROVED` | no | Reestablish the private window identity before requesting action. |
| `LAUNCH_FAILED` | yes | Inspect startup details and confirm removal of allocated resources before retrying. |
| `VM_IDENTITY_UNPROVED` | no | Check the prepared revision, native viewer identity and layout binding. |
| `CANCELLED` | yes | Inspect delivery and use a fresh observation once cancellation and custody are settled. |
| `REFUSED` | no | Read the terminal reason and correct the cause before requesting new input. |
| `UNPROVED` | no | Check independent application state and recover any missing effect proof. |
| `INPUT_UNCERTAIN` | no | Stop input and recover the original terminal before issuing another action. |
| `UNCERTAIN_OUTCOME` | no | Recover the original result and inspect application state without replaying input. |
| `CLEANUP_UNPROVED` | yes | Retain custody. Check owned resources and retry close on the owning connection. |
| `viewer_not_ready` | yes | Check the saved viewer and guest viewport bridge. |
| `foreign_endpoint_binding` | no | Refresh the saved endpoint and match the live host, run and session. |
| `retired_session` | no | Select a current owned session before sending a proposal. |
| `stale_endpoint_revision` | no | Refresh the saved record and use its current revision. |
<!-- END TOOL MAP REFUSALS -->

## Release qualification

Commit the final lab log first. Pin that lab commit in the product's `lab.lock`, then commit the product candidate. After integration, read both heads again and compare `git show HEAD:lab.lock` in the product checkout with the lab's `git rev-parse HEAD`. A later lab log commit requires a new product pin and a fresh candidate.

Use the committed product and lab revisions for the lab runner's `--mode exact-release --scope full`. Check the tool map and package versions, then match the installed smoke report and the `.github/workflows/standpoint.yml` result to the same product commit. Record both revisions, the lock digests and the exact artifact inputs and digests with the qualification results.
