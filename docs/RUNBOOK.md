# Operate Standpoint over MCP

Start the installed entry point with `mcp` and no task argument. Keep the same stdio connection for the sessions it owns. The client initializes MCP and reads `tools/list`. Use the advertised argument schema. The first text content item from `tools/call` is a JSON reply with `ok`, `code`, `result` and `evidence`. An observation can also carry PNG content. Inspect `code` and the result's delivery and effect fields even when `ok` is true. [MCP and CLI rows](../MAP.md#promises) · [Wire schema](../contracts/control-v2.schema.json)

## Run a bounded plan

On a dynamic connection, check `tools/list` for `standpoint_run` and read `result.run` from `standpoint_capabilities`. A matching build whose Run probe cannot start keeps the tool listed with `available=false`, a reason and a remedy. An identity or negotiation mismatch withdraws both. Use `standpoint_propose` and `standpoint_wait_verify` for individual actions while Run is unavailable. Use `result.run.request` for the schema when Run is available. [Run ownership](../MAP.md#bounded-runs-over-mcp)

Select targets from a fresh `standpoint_observe` reply. Send `mode: "execute"` with its opaque top-level `context`, a new `run_id`, `steps` and `timeout_ms`. Copy `schema` from `result.run.request` and `evidence_policy` from `result.run.evidence_policy`. Give each input at least the advertised `min_room_ms` for its route. The GUI routes are CDP, AT-SPI and visual. Check [serial eligibility](#provisioned-vm-console) separately after opening a prepared VM. Omit the control-v2 fields `request_id` and `dry_run` in both modes.

For Browser runs, use `result.run.cdp_steps` to match the observed target and expected proof. Activations and Enter use its `activation_min_room_ms`. Use the advertised initial budget for editable focus clicks. The reduced HV042 floor applies to qualified internal rechecks on the same focus probe. An acknowledged raster click can end `UNPROVED` with `region_change_unproved` when click-bound readback is missing. Before typing into a retained native datalist target, check the top-level `limitations` in `standpoint_observe` for `unproved_browser_popup:datalist-<id>`. Use individual proposals for Browser selects and to prove a script button's change. A Run can only [press it without proof](#press-a-button-without-proof). Public Run reserves `skill`, `chain`, `settlement` and `max_in_flight`. [Route evidence](../MAP.md#bounded-runs-over-mcp)

Match each target to its actions and proof. Issued IDs take `click`, `type` or `key` with `state`, `value` or `document`. A `point` or `match` takes `click_at`, `right_click`, `scroll`, `type`, `key` or `hold` with `region`. Serial plans use `session`. For a form, click each field and type into the same ID, then observe and submit in a [new Run](#press-only-in-the-first-step). In a Browser, observe again after a `point` step before using IDs. A plan that mismatches them returns `REFUSED` before input with `result.path`, such as `/steps/1/target`, and the admitted kinds in `result.expected`. If `next_action` offers the same context, correct that step and execute with a new `run_id` without observing again. Otherwise observe first. [Run proof routes](../MAP.md#bounded-runs-over-mcp)

To wait for a Browser answer, send a `wait` step with one of these `wait_until` predicates. Name the pane with the issued ID of any control inside it.

```json
{"kind": "appears", "container": {"kind": "id", "id": "<issued ID>"}, "role": "button", "name": "Copy"}
{"kind": "text_stable", "container": {"kind": "id", "id": "<issued ID>"}, "for_ms": 3000}
```

The container is the nearest log, feed, main, dialog, tabpanel, complementary, navigation or vertically scrolling pane around that control, or the page. `appears` needs one new visible match. `text_stable` needs text that differs from the start of the wait and then stays the same. `result.receipts[].matched` gives the match and its box, or the digest, length and stable time of the text. A pause in a stream also satisfies `text_stable`, so prefer `appears` when the page adds a control at the end. For a wait longer than one step, observe after `wait_unmet` and send the same predicate again, with the same container ID even when that control left the view. The first baseline holds until input is sent, so an answer that arrives between two Runs still counts. Observe before starting: what is already there never matches. `ambiguous_target`, `container_lost` and `rotated_document` end the wait early.

### Press only in the first step

A press is a click on a button, link, menu entry or drop-down, Enter (also in a text area), a shortcut, or any click or typing at a `point` or `match`. It can send, pay, delete or overwrite, so a Browser or Program Run sends one only as its first step, on the screen you have just observed. Later steps may wait, assert, scroll, click into a text field, type into it, and use `ctrl+a`, `ctrl+shift+home`, `left`, `right`, `home`, `end`, `backspace`, `delete`, `ctrl+z` and `ctrl+y` in it.

A later press is not sent. The Run returns `STOPPED`, and the receipt at `result.stop_index` has `reason: "look_first"` and `dispatch_count: 0`. The steps before it stand, so a form is filled in and waits for its submit. Observe, check the screen and send the press as the first step of a new Run. This also holds after a press whose `wait_until` was met. A page that saves or sends by itself while text is typed stays outside this rule.

### Press a button without proof

Nothing can prove beforehand what a menu, Load more or script Save button will do, so a Run refuses that click unless you ask for it with `expect: {"kind": "delivery"}`:

```json
{"action": {"kind": "click"}, "target": {"kind": "id", "id": "<issued ID>"}, "expect": {"kind": "delivery"},
 "wait_until": {"kind": "appears", "container": {"kind": "id", "id": "<issued ID>"}, "role": "menuitem", "name": "Export"}, "timeout_ms": 10000}
```

The click goes once to any issued control that is not a text field or select, and needs the route's `min_room_ms`. Its step is always `UNPROVED` with `native_outcome: "delivered"`. Without `wait_until` the Run stops there, and `reason` tells what the page showed: `effect_unproved` when it changed during the click, `browser_click_effect_unobserved`, `browser_dom_changed_before_press`, `rotated_document` or `js_dialog_open`.

The click must be the first step. With `wait_until`, the Run goes on once `appears`, `text_stable` or a `node` property such as `expanded` is met in the same document. A `node` state that already holds returns `condition_already_met` and sends nothing. The condition proves a state of the page, not that the click caused it: a page that adds the match by itself, or redraws it after different text, meets it too. After `wait_unmet`, observe and send the same predicate in a `wait` step. Its baseline is still the one from before the click, and a later click that is refused unsent keeps it. Observe again to use a control that the click added.

### Read the reply

Read the ordered `result.receipts` and `result.verified_prefix`. An `UNPROVED` effect stops prefix advancement, even when a met condition let the Run go on. `result.stop_index` names the step that stopped. Never send an `UNPROVED` click again without observing its result. The native clock is in `result.timing`. The enclosing reply carries MCP timing and can provide a verified session `context` for the next observe or close. Observe again before starting a new plan. [Run proof routes and evidence](../MAP.md#bounded-runs-over-mcp)

After reply loss, `PENDING` or `RUN_REPLY_UNCERTAIN`, keep the owning session and connection open. Send only `schema`, `mode: "rejoin"` and the original `run_id`. Rejoin reads the committed prefix without repeating input. A changed plan under that ID yields `run_body_changed`. A missing or foreign binding yields `unknown_run`. Inspect the application after a stop and keep input fenced while delivery remains uncertain. [Run contract](../contracts/standpoint-run-v1.schema.json)

## Browser and Program sessions

Chrome singleton sockets and relocated private endpoints use the MCP process's `TMPDIR` (`/tmp` when unset or empty). When a trusted `TMPDIR` is too long for Chrome's singleton socket, Chrome uses a private directory under the MCP process's `XDG_RUNTIME_DIR` when set and trusted, or under trusted `/tmp`. The launch receipt records `chrome_tmpdir`, which is removed with the session. Missing or unusable temporary roots return `tmpdir_unusable` with the configured path. The temporary root and its ancestors can be group- or world-writable only if they are root-owned and sticky.

1. **List.** Call `standpoint_launch_list` with `kind: "browser"` or `kind: "program"` to discover launch candidates. Browser discovery by name can enumerate account-profile metadata. Use an explicit authorized disposable profile root as the browser query when checking profiles, or open a known Chrome executable directly in fresh mode. Continue a cursor with the same query on the same connection. Call `standpoint_session_list` for current sessions and states.
2. **Open.** Call `standpoint_session_open` with `launch`, `pace`, `risk_ceiling` and `ready_include: []` for a compact ready view. Use a fresh Chrome profile and `about:blank`, or a discovered editor as a Program `argv` for a disposable buffer. Wait for `AGENT`. Keep each session's view and binding together. The task-free route echoes `pace` and `risk_ceiling`. [Launch schema](../contracts/launch-v1.schema.json) · [Known limits](../MAP.md#findings)
3. **Observe.** Start from the ready `result.observation` and its reply's top-level `context`. If open yielded no ready view, flatten `result.context` into `standpoint_observe` arguments. Select an offered action. Add `"structure"` or `"image"` to `include` when needed. With `browser_first_paint_pending`, observe again after paint before choosing a document target. A painted blank page can have an empty target list.
4. **Propose.** Call `standpoint_propose` with a fresh `request_id`, the live opaque `context` and the offered `action`. This example types an ASCII marker into the focused editor. For an owned Chrome field click, use `kind: "click"` with the live ID in `target`. Confirm focus before typing. A visual action such as `click_at` also takes the `region` where you expect the change.

   ```json
   {"request_id":"insert-1","dry_run":false,"context":"<view-context>","action":{"kind":"type","text":"<generated-marker>"}}
   ```

   The `message` of a refused call names the field, what arrived by type and size, what is accepted and the next step, in at most 300 characters. It never repeats submitted text. `data` has the same facts as fields.

   A refused proposal or run can return `send_instead`, the complete next call as `tool` and `arguments`: your corrected call, or an observe when the context is not live. Check that it does what you want and send it unchanged.

   Omit `successor_include` for the default compact successor. Pass `"successor_include": ["targets"]` to lift the compact target cap or `"successor_include": []` to skip the view. `successor_include` and `ready_include` take the same words as `include` on observe. `text` adds [page 1 of the page text](#read-the-text-of-a-page) to the view, and `["text"]` alone adds it to the compact view. Native discovery still has its own bounds. Compact views cap targets at 24, or 12 for Calculator and Program views offering `type`.

5. **Verify.** Read the proposal reply first. After `SETTLED`, check the effect independently. If the reply is lost, delivery is pending or uncertain, or a short `timeout_ms` ends the wait, call `standpoint_wait_verify` on the same connection. Give the wait its own request ID and look up the original proposal without redispatching.

   ```json
   {"request_id":"verify-1","dry_run":false,"original_request_id":"insert-1"}
   ```

   To verify by `proposal_id`, pass the original session binding fields and `observation_id` instead of `original_request_id`.

   Reuse a current successor `result.observation` with the top-level `context` of the reply that carries it. Open and proposal replies embed `NestedObservation`. Its raw session binding is in `result.context` on open or `result.next_context` after settlement. The standalone observation schema requires a `context` field in `standpoint_observe`'s `result`. [Observation schema](../contracts/observation-v1.schema.json#/$defs/NestedObservation)

6. **Close.** Send the latest verified context to `standpoint_session_close`. Use the advertised flat fields, the nested `context` object, or a caller-bound opaque `context` token. Send one form per request on the owning connection. Require `result.state: "CLOSED"`. On EOF, check process exit and any resident receipt for `status: "closed"` and `owned_objects_absent: true`. Retain custody on `CLEANUP_UNPROVED`. [Custody and evidence](../MAP.md#promises)

For `HOLD`, follow the stated retry delay and remedy. A session-open `HOLD` with reason `active_session_limit` or `display_range_exhausted` is terminal for that request ID. Follow `close_session_and_submit_new_request` to free capacity and open with a fresh ID. [MCP transport interruption](#mcp-transport-interruption)

To recover a visual mark crowded out of a compact view, call `standpoint_observe` with the latest verified session binding. If open used `ready_include`, pass `include: ["targets"]` to lift the compact cap and include visual marks. If open omitted `ready_include`, pass `include: ["targets", "labels"]` to include visual marks in a view with named elements. Use the recovered mark ID with the fresh reply's top-level `context`. You can also page a current compact view by passing its `next_cursor` as `cursor`. Use the paged mark ID with the original observation's top-level `context`.

If the successor is absent, focus or the document changed, or a proposal returns `STALE_FRAME`, `invalid_context` or `mixed_forms`, call `standpoint_observe` with the latest verified session binding. Select the target again and use the fresh view's context in one proposal form. After a historical reply without current context or a `NO_LEASE` refusal, recover authority first. For `HOLD` with reason `session_busy` and next action `retry_original`, wait for `retry_after_ms` and retry the same proposal. On `INPUT_UNCERTAIN`, recover the original delivery before further input, then observe from current authority.

`UNPROVED` with `delivered` means that the input arrived and its effect was not proved. The session goes on, whatever the window did. Read the application independently before choosing the next action, and never repeat the input on this reply alone. Follow `result.next_action`: `read_result_observation` names a usable view in the same reply. Observe again for a late effect. MU38 Lab fixtures settled Browser canvas clicks and drags when prompt paint was tied to the press or swept path and the perimeter stayed stable. Timer, fade and outside paint controls stayed `UNPROVED`. For a Browser button, name its own box as the region. Another text or mark on the button proves the click. Its hover, focus and press colours, or a change beside it, do not. The installed reproduction remains pending. [Canvas and hover evidence](../MAP.md#promises) · [Issue #56](https://github.com/oguirado/Standpoint/issues/56)

After `CLEANUP_UNPROVED`, repeat `standpoint_session_close` on the same connection with the same opaque context and a fresh `request_id`. Replaying the original ID retrieves its recorded outcome. When `error_detail.reason` is `program_residual`, `error_detail.next_action` names remaining custody and reports the disposition of the private display. After `CLOSED`, the original ID can still recover a retained reply and cleanup authority is retired.

A proved Program or owned Browser close can report `close_method` as `graceful` or `group_drain`. Optional `close_phases` can include `group_term_grace` and `resident_exit` for either route. Browser phases also include eligible `window_notify`, `cdp_release`, `profile_idle_after_notify`, `profile_idle_after_owner_term`, `group_term`, `group_reap` and `profile_cleanup`. `window_notify` times the window notification call, with outcome `sent` or `not_sent`, and is omitted when the call is skipped. For notified owned Chrome, the drain sends TERM to the leader first and allows a bounded helper TERM grace after the leader exits. Program phases include eligible `program_exit_after_notify` and `escapee_term_grace`. Each reported phase carries `elapsed_ns` and `outcome`. A Program phase can include `survivors` naming processes that needed KILL. On incomplete EOF cleanup, the journal retains custody. Verify process exit and the on-disk custody receipt. [Close ownership](../MAP.md#promises)

For owned Browser selects, read `targets[].select` from the current observation, focus the target and use an offered `type` or navigation key on that focused control. Use an exact option label or value for `type`. On eligible private Chrome, Standpoint can park the pointer once and recheck the field before typing. Successful recovery can report `effect.pointer_park`. If overlap persists and yields `REFUSED` with `browser_tooltip_overlap` and `not_sent`, observe again after it clears before attempting a fresh proposal. [Browser proof and fixture scope](../MAP.md#promises)

For OCR, request `include: ["ocr"]` on observe. For the ready observation, use `ready_include: ["ocr"]` on open. Set `ocr_languages` on either call when needed. Use returned text and validated line boxes as observation data. Inspect OCR availability on the installed host. [Observation evidence](../MAP.md#promises)

An owned Browser view may carry `browser_visual_pending` even with CDP targets. A blank pending view omits OCR and label extraction. Observe again when you need painted content. A canvas-only tab can report `tabs[].visual_status=visual_unpainted` after the paint watch expires. For a Program raster gesture, use compact observe or include `"targets"` in the explicit view and check its advertised action and current context. [Readiness and observation evidence](../MAP.md#promises)

For Program structure, inspect `ax_coverage` when present. Its scope is `window` or `spreadsheet`. A `partial` walk carries reasons and `omitted_subtrees`. `ax_viewport_unproved` means the walk could not enclose a viewport and its controls may be unread. `ax_click_inventory_changed` reports a separate change to the click inventory. A label-bound click needs complete control readback, and the native receiver rechecks its extents before input. [Observation schema](../contracts/observation-v1.schema.json) · [Program evidence](../MAP.md#promises)

Compact observations with named CDP or AT-SPI targets return visual mark geometry without labels by default. When retained marks are unlabeled for this reason, the reply includes `visual_marks.labels = "on_request"` and the `mark_labels_on_request` limitation. Request `include: ["labels"]` for mark labels or include `"ocr"` in a compact view for labels and a separate full-frame OCR read. Views without semantic targets label their visual marks by default. When no element of a Program or Browser view has a name, `include: ["targets"]` alone brings the visual marks with their labels. Labels that would pass the deadline of that view are left out with `ocr_timeout`. Each compact page batches the crops that need Tesseract, which reads each crop on its own OCR page. Labels describe the current frame. Action verification uses its own effect evidence.

When a compact Browser or Program view returns `next_cursor`, call `standpoint_observe` with that value as `cursor`, the view's session binding fields and a fresh `request_id`. Choose `include` and `ocr_languages` on the initial observe. Each continuation returns the next `targets`, the issuing `observation_id` and `frame_id`, and the remaining row count in `targets_omitted`. The last page has a remaining count of zero [MEASURED]. The initial view carries AX coverage and counts visual mark omissions, including marks omitted from the first page. Page `limitations` and target `label_reason` report OCR limits independently. A replacement frame, custody change or expiry ends paging. On `STALE_FRAME`, start with a fresh observe. [Control schema](../contracts/control-v2.schema.json)

### Read the text of a page

Observe the page, then send the same tool `include: ["text"]` with the view's session binding, a fresh `request_id` and, as `container`, the ID of any target inside the pane. The pane is the one that the [page waits](#run-a-bounded-plan) use, and `sha256` equals the digest of a `text_stable` match on the same text. Omit `container` to read the whole page.

You can also ask for `text` next to other sections. The new view then carries page 1 of the whole page as `result.text`. If that text cannot be read at once, or you name a `container`, `result.text` has `status: "unavailable"`, the reason and how to ask for it, and the other sections are served as usual.

```json
{"include": ["text"], "container": "<issued ID>", "page": 2}
```

The reply has the rendered text of one page, its `page` number, the number of `pages`, and the `chars` and `sha256` of the whole text. Joined in order, the pages are that text exactly. Page 1 starts a reading. Later pages can come in any order, so read the last ones for the newest answer in a long chat. Each page is checked against the text that page 1 had. If it changed, `text_changed` ends the reading and you start again at page 1. Reading keeps the current view and its offers. A container ID belongs to its view. After `STALE_FRAME`, observe again and go on with the same page number and the new ID.

Field values, hidden elements and frames are not in the text. `limitations` names frames and shadow roots that were left out, and transparent text that was not. Masked text, a credential editor or an invisible one with content inside the pane refuses with `sensitive_text`. The text is an observation. It proves no effect of an earlier input.

### Download a file

Click the link or button as any other control, by name, by position or in a Run. When the click started a download, the reply is `SETTLED` and `result.effect.download` tells what Chrome reported.

```json
{"name": "invoice.pdf", "state": "finished", "bytes": 48213, "path": "/.../downloads/invoice.pdf"}
```

`state` is `started`, `finished` or `canceled`. The call waits half a second for a small file. A longer one is `started`, and `result.downloads` of the next observation has its final state. That list holds the newest eight files of the session, also those that the page saved by itself. `path` appears with `finished`.

The folder is private to the session, also with a copied or a persistent profile, and never the user's own. Closing the session cancels what still runs and removes the folder with its finished files, so copy what you need first. The files of one session may hold 2 GiB together. Standpoint cancels a file that would exceed that, with `reason: "size_limit"`. It opens and runs nothing.

A page suggests a name and no path. Separators and control characters become `_`, a leading dot is dropped and a name that exists gets a number.

A click is proved by a file only when the page asked for it with that click. `UNPROVED` with a new row in `downloads` means that the connection was not seen, for example when the page first fetched the data. The first file that a page saves by itself within 50 ms of the click cannot be told from one that the click asked for. In a Run, the click stops with reason `download_started` or, with `wait_until`, goes on when its own condition is met. A browser that the user lent keeps its own download settings.

### Insert exact text

Read `capabilities.actions`, `capabilities.effects` and `limitations` on a fresh observation. Use `type_visible` with that observation's context and a region covering the focused editor. In an owned Browser, a region that shares no area with the focused field returns `REFUSED` with `focused_field_outside_region` and `dispatch_count=0`. Click the intended field, observe again and resubmit. The text is normalized to NFC and accepts up to 1,024 UTF-8 bytes [CITED] after normalization. The semantic `type` proposal accepts ASCII and has its own receiver rules.

| Focused receiver | Observation effect | Insertion |
|---|---|---|
| Owned Chrome text input | `exact-text-single-line` | Plain text. The owned field and document must still match. |
| Owned Chrome textarea | `exact-text-multiline` | Plain text, line feeds and literal tabs. CDP inserts text outside the X keymap and verifies the value and selection. |
| Owned Program with a focused single-line AT-SPI editor | `exact-text-single-line` | Plain text. The active X keymap supplies available strokes. Other Unicode uses the clipboard of the session and exact value and caret readback. |
| Owned Program with a focused multiline AT-SPI editor | `exact-text-multiline` | Plain text, line feeds and literal tabs. Tabs use the clipboard of the session, whose recipient is checked at delivery. |
| Program without a qualified editable receiver, including unregistered Tk controls | `text_keymap_only` limitation | The active X keymap must represent every stroke. Exact insertion is unproved and literal tabs are refused. |

When `literal_tab_unsupported` appears, focus an eligible multiline editor and observe again before submitting TSV. `key` or `key_visible` with `Tab` sends the Tab key for navigation or app shortcuts. A single-line offer reports `multiline_text_unsupported` for line feeds. When no exact receiver is witnessed, Browser raster actions can still send supported keymap strokes within the owned surface.

### Press any key or shortcut

`key`, `key_visible` and the `key` step of a visual run take the same form in every owned Browser and Program session: any of `ctrl+`, `alt+`, `shift+` and `super+`, in any order, then one key. A key is a character of the session's layout (`x`, `ñ`, `/`) or a name (`space`, `Return`, `F10`, `Page_Up`, `KP_Enter`). Any other key of the layout is written as its X keysym, such as `0x1008ff14` for play. Shift and the third level key are added when the layout needs them. All keys are up again after the call. Use `type` for text.

`key` reads the effect back where the control allows it. Every other `key` is proved on the whole frame, so prefer `key_visible` with a region when something else on the screen moves. An unknown name returns `unsupported_chord` with the expected form, and a key that the layout lacks returns `unsupported_key`. Nothing is sent for the chords in this table:

| Reason | Where | Chords |
|---|---|---|
| `closes_browser_window` | Browser | `Alt+F4`, `Ctrl+W`, `Ctrl+F4`, `Ctrl+Shift+W`, `Ctrl+Shift+Q` |
| `opens_developer_tools` | Browser | `F12`, `Ctrl+Shift+C`, `Ctrl+Shift+I`, `Ctrl+Shift+J` |
| `opens_browser_window` | Browser | `Ctrl+N`, `Ctrl+Shift+N` |
| `locks_keyboard` | Everywhere | `Caps_Lock`, `Num_Lock` |

With several tabs open, `Ctrl+W` still closes the current tab when `capabilities.tab_shortcuts` offers it. A borrowed window takes only the keys that its grant names, with neither Super nor the clipboard.

### Hold keys or a button while the pointer moves

`hold` keeps up to four keys and one mouse button down for `ms`, at most 2,000, and moves the pointer meanwhile. Use it to walk and turn, to turn a 3D view with the middle button, to paint or to scrub. Everything is up again when the reply comes, also after an error.

```json
{"kind": "hold", "ms": 600, "keys": ["w", "shift"], "by": {"dx": 200, "dy": 0, "ms": 80},
 "taps": [{"button": "left", "at": 100, "ms": 200}], "region": {"x": 0, "y": 0, "w": 800, "h": 600}}
```

| Member | Meaning |
|---|---|
| `keys`, `button` | Held for the whole time. Keys take one name each, like `w`, `space`, `shift` or `f1`. Buttons are `left`, `middle` and `right`. |
| `by` | Moves by an amount, evenly in steps of 8 ms, over its own `ms` or the whole time. |
| `path` | Moves along up to 16 points at an even speed. One point stays there. Send `by` or `path`, not both. |
| `x`, `y` | Where the pointer goes before anything is pressed. Without them a path starts at its first point, and any other hold where the pointer is. |
| `taps` | At most two keys or buttons that go down at `at` and up after their `ms`, 40 by default. |

`result.delivery.sent` says what went out: the keys, the button, `moved`, the taps and the real `ms`. The view comes after the end, as after any action. A hold does not need the region to look as it did in the observation, because the scene can move by itself. A region that keeps moving stays `UNPROVED`.

A game or a fly mode takes the pointer for itself and reads only relative motion. Use `by` there. The reply then has `pointer: "taken_by_program"`, a point has no effect, and a path returns `pointer_grabbed` unsent. A page that locks the pointer first shows a browser bubble, and holds return `unproved_browser_popup` until it is gone. A Browser hold refuses Ctrl or Alt with another key, and F12.

A person who takes control, a cancelled call or a lost window ends the hold at once. `sent.stopped` names the reason, and `sent.rest` is `unknown`. `ms` and `moved` tell how much had gone out. Nothing is sent again. If the resident itself is killed, a separate process lets go of the keys. A hold needs the private display of its session, so a borrowed window takes none.

In a Run a hold starts at its target and counts as a press. Give its step more time than `ms`.

### Copy and paste in an owned session

On Profile D, use a compact observation or request `"targets"` and check `capabilities.effects` for `private-clipboard-copy` and `private-clipboard-paste`. Submit `{"kind":"copy"}` with the source observation context. Copy requires a nonempty selection in an eligible text control and replaces what a program of the session last cut or copied. The selected bytes stay in the session and retain their original UTF-8 encoding, up to 1,024 bytes [CITED] of text without control characters.

Focus and observe the destination in the same Chrome document or Program drawable. Submit `{"kind":"paste"}` with the new context. The receiver must still match at dispatch. When a program of the session has cut or copied text since, by a key or a menu, paste takes that text. Paste verifies the complete replacement value and caret, and returns its SHA-256 digest. Program releases its temporary X11 clipboard owner after transfer. A proved copy remains available if an acknowledged paste lacks readback. Password and other sensitive fields are excluded from the available receivers.

The `key` actions `Ctrl+C` and `Ctrl+V` use the same clipboard operations in eligible Browser and Program sessions. As `key_visible`, and `Ctrl+X` in both, they are pressed like any other key: the program cuts, copies or pastes by itself and the region is the proof. In a text field with the focus, `Ctrl+V` also takes the text that `copy` holds. The clipboard of an owned display belongs to its session. Replies carry a digest at most, never its content. Text that Standpoint enters by the clipboard keeps a copied text and replaces a copied picture. The text copied before that picture does not come back. Prepared serial VMs use `Ctrl+C` for line interrupt. Rejoin an interrupted proposal with `standpoint_wait_verify` to recover its receipt and dispatch count.

### Keep sign-ins in a persistent profile

`fresh` profiles and `private_clone` copies are deleted on close, so a token that a site renews during the session is lost with them. To keep it, open the Browser with a named profile:

```json
{"kind":"browser","executable":"google-chrome","url":"https://example.org/","profile":{"mode":"persistent","name":"chat-work"}}
```

The first open creates `$XDG_CONFIG_HOME/standpoint/browser-profiles/<name>` with mode 0700, using the MCP process's variable or `~/.config` when it is unset. Later opens reuse it and return the same `profile_id`. A name has 1 to 64 ASCII letters, digits, dots, underscores or hyphens and starts with a letter or digit. The mode takes no path, so another user data directory, such as the account's own Chrome profile, cannot be selected. [Launch schema](../contracts/launch-v1.schema.json) · [Ownership](../MAP.md#promises)

A person signs in with their own hands. Standpoint has no sign-in step and never reads, copies out or logs the profile's stored data. Once the first session has created and closed the profile, the person can open it on their own desktop, sign in and close every window:

```bash
google-chrome --password-store=basic \
  --user-data-dir="${XDG_CONFIG_HOME:-$HOME/.config}/standpoint/browser-profiles/chat-work"
```

Keep `--password-store=basic`. Sessions use that store, and cookies saved under the desktop keyring would be unreadable to them. It encrypts with a fixed key, so the directory's mode is what protects the profile. Exclude it from shared backups.

Close with `standpoint_session_close`. Chrome gets five seconds to write its cookies and storage, and `close_phases.profile_cleanup` reports `kept`. If the MCP client is killed, its resident closes the browser the same way. If the resident is killed too, the next open waits for the orphaned browser, or ends it, before it starts. Chrome writes cookies in batches of up to 30 seconds, so a killed browser can lose the last ones.

| `error_detail.reason` | Meaning |
|---|---|
| `persistent_profile_in_use` | Another session holds the profile. One session can use it at a time. |
| `persistent_profile_locked` | Chrome's `SingletonLock` names a live Chrome that Standpoint did not start, another host or another PID namespace. The lock stays in place. |
| `persistent_profile_unsafe` | The directory is a link, belongs to another account, is not mode 0700, or holds content without Standpoint's record. |

`standpoint profile-list` names the kept profiles and reports each one as `available`, `in_use` or `unsafe`. Over MCP, `standpoint_launch_list` with `kind: "browser"` and `include_profiles: true` returns the same rows in `result.persistent.profiles`. `standpoint profile-delete <name>` deletes one profile and its sign-ins for good. It refuses a profile that is in use. There is no MCP tool for deletion.

### Watch a session and take control

`standpoint view` lists your live Browser and Program sessions with their window or page title and who controls each one: `AI`, `human`, or `none` when a session takes no input. With an ID, or when there is only one session, it opens that session in a window of the current desktop:

```bash
standpoint view 5d6dc6
```

`standpoint mcp --viewer desktop` opens a window for every new session. Give the server the desktop's `DISPLAY` and `XAUTHORITY`. The windows leave the keyboard focus where it is, and close with their session. No tool can open one. A window that fails to open leaves the session as it is, and `viewer.json` says why.

The bar has one state and one button. **Take control** waits up to five seconds for an AI action in flight. Then the bar turns orange, and your mouse and keyboard act in the session until you press **Stop**. The session borrows your keyboard layout from the first key that differs, and gets its own back before the AI does. The picture keeps its proportions at any size.

Closing or losing the window lets go of every key and leaves control with you: open the window again and press **Stop**. Until then the AI's calls answer `NO_LEASE` with `human_return_pending`, and afterwards `human_returned` with `next_action: session_resume`.

- One window at a time has control. Others can watch.
- The window needs an X display, which a Wayland desktop offers through Xwayland. It never opens on a display that Standpoint made for a session, where the AI's input could reach the button.
- Custody ends when a menu, popup or dialog covers the session's window during your turn. The session then accepts no more input. Close it and open another.
- The list shows a page title as the AI last observed it, and the program's name before that.
- Nothing you type is written to a receipt or a log.

## Hand over an existing selection

Use this route only with a cooperating application on a private X11 display. The owner chooses a visible, focused window or a linked tab and stops other input until detach. Ordinary `host attach` stays read-only. The grant permits only `Up` and `Down` on a selection. The observation exposes its index, with no pixels, labels, text entry, clipboard, Run or tab switching.

1. Choose a fresh public `id` of 32 lowercase hexadecimal characters. For a Program, the focused top-level window must accept directed X11 arrow events and publish the STRING property `_STANDPOINT_SELECTION` as `id:index` after each change. Withdraw it on any sign-in, challenge or loss of readiness. For a Browser, use an already linked local Chrome instance and a single visible native `select` with `data-standpoint` equal to the id. The page must be free of forms, text fields, child frames and dialogs. The adapter holds that node in its original document and changes its selection with input and change events. Browser authentication stays in the renderer.
2. The operator supplies a private regular JSON file, mode `0600`, containing `id`, `display`, absolute `xauthority` path, numeric `xid`, `pid`, `start_time` (process birth in Linux clock ticks), `executable` (the resolved process executable path), and `expires_ns` (absolute CLOCK_MONOTONIC nanoseconds, at most 300 seconds ahead). For a linked tab include `tab` with the loopback CDP `port`, `browser_id`, page `target` and main frame `loader` ID. Never put passwords, cookies or profile data in this file. Keep the file and endpoint details outside client requests.
3. Start `standpoint mcp --receiver-grant FILE`. Pass only `{"kind":"receiver","id":"…"}` as the launch object of `standpoint_session_open`, with the usual pace and risk ceiling. The matching open consumes the grant on this transport, including on refusal. Only one linked receiver can hold a display. Inspect `result.receiver` and the session control epoch, then call `standpoint_observe`. The selection view uses `standpoint.receiver.observation/v1`. Send its opaque context and `{"kind":"key","keysym":"Down"}` to `standpoint_propose`. Require `SETTLED` and verify the new index before using the successor context. `Up` moves back.
4. Stop on any challenge, sign-in or uncertainty. Unlink the grant to revoke further input. Close with the latest session context using `standpoint_session_close` and require `CLOSED` before resuming manual input. Closing or EOF drops the private resident and its link. The application, renderer, other tabs and display remain with the owner. Never retry a possibly delivered key.

## MCP reply timing

The optional `timing` object in the first text item of a `tools/call` reply follows `standpoint.timing/v1`. `total_ms` is elapsed monotonic time from request decoding through encoding the reply content. Stages are exclusive, non-overlapping slices in order of first occurrence. Each entry combines the repeated slices for its name, including polling. The stage times sum to at most `total_ms`. Any difference is unattributed time. Consumers check that sum separately from JSON Schema validation. The timing member, final envelope assembly, and stdio write and flush follow this interval. [Timing contract](../contracts/timing-v1.schema.json)

`admit` covers request decoding and transport validation. `dispatch` covers registry and coordinator activity outside the joined native spans. When the current response joins to native records, stages can identify `launch`, `observe_capture`, `atspi`, `cdp`, `dispatch_input` and `settle_probe`. The stage name fixes its kind. Only `queue_wait`, `poll_wait` and `settle_wait` have kind `wait`. Other blocking activity falls within its enclosing work stage. `project` covers reply projection and `serialize` covers text and any image content. The public v1 stage inventory is fixed. Native proposal `pointer_park` is internal. Run parking stays within `cdp` in the native run timing record.

For `ACCEPTED`, `HOLD` and replayed replies, `total_ms` measures that individual call. Client-side polling and elapsed time from a prior call are outside its interval. Sort stages whose `kind` is `wait` by `ms` to compare observed waits across calls. Preserve the operation, terminal status and requested observation features with each sample. Browser proposals can report exclusive `dispatch_breakdown.hover` and `successor_projection`. Eligible Program replies account for requested full-frame OCR in `ocr`, with mark scanning and crop labeling in `marks`. Lab TIM2/TIM3 measurements join the install receipt, release build identity and MCP build revision before comparing samples. [Reply schema](../contracts/control-v2.schema.json) · [Timing ownership](../MAP.md#promises)

## MCP transport interruption

The JSON-RPC `id` is an integer or string. It identifies the call on this stream, while Standpoint's `request_id` identifies the logical operation. Match the value and type in `notifications/cancelled` at `params.requestId`. Reuse an `id` after both its reply flushes and its owner finishes. While the first `7` is live, Standpoint discards the second line without a reply and accepts `"7"` independently. [Ingress](../standpoint/mcp.py)

```jsonl
{"jsonrpc":"2.0","id":7,"method":"ping"}
{"jsonrpc":"2.0","id":7,"method":"ping"}
{"jsonrpc":"2.0","id":"7","method":"ping"}
```

Before admission, `-32000` reports `error.data.reason`, such as `cancelled` or `deadline`. A full queue returns `queue_overflow` for excess calls and applies backpressure to sustained bursts. Drain replies before resubmitting overflowed work. These refusals and raw framing or validation errors spend no context and dispatch no input. For `standpoint_launch_list` with `kind: "program"` and `limit: 0`, `-32602` identifies `/limit` in MCP and `/args/limit` in raw control. [Ingress](../standpoint/mcp.py) · [Validation](../standpoint/protocol.py)

After admission, read the tool reply's delivery evidence. `CANCELLED_BEFORE_INPUT` or `not_sent` records zero dispatches. A delivered `SETTLED` or `UNPROVED` retains its receipt, and `ACCEPTED` keeps the claim pollable. The active proposal wait is capped at the earlier of the request deadline and receipt of cancellation plus 100 ms [CITED]. In the pinned MU7 pipe fixtures, queued cancellation replies took 0.26–1.00 ms [MEASURED]. Active calls with proof still pending returned `ACCEPTED` in 100.6–100.8 ms [MEASURED]. [Proposal wait](../standpoint/mcp.py) · MU7 (`0.0.30`, Lab `CHANGELOG_HISTORY.md` via [`lab.lock`](../lab.lock))

Live EOF lets queued discovery and status calls drain and signals disconnect to other tool calls. Broken stdout also signals disconnect. An admitted write can already have landed. After EOF, verify exit and cleanup before releasing custody. [Shutdown ownership](../MAP.md#promises)

On the owning connection, recover a pending `request_id` with `standpoint_wait_verify`. Pass that ID as `original_request_id` and give the wait a separate `request_id`. Read `result.next_action` and any `result.retry_after_ms` or `error_detail.retry_after_ms`. Exact replay uses the original `request_id`, opaque token, field spellings and arguments. A changed body can yield `REQUEST_ID_CONFLICT`. An in-flight duplicate requesting a ready or successor view can wait through the original deadline. A completed replay can return the retained view while its frame, holder, epoch and unspent grant remain current. When the reply reports `next_action=observe`, take a fresh observation. Keep input fenced while delivery is unknown. [Recovery evidence](../MAP.md#promises)

A session has no fixed number of proposals or Runs. The resident journal closes a history segment after 32 settled proposals and keeps the terminals of the last 32 closed segments. When its directory reaches 4,096 files, the oldest finished and reported Runs give up their records, but the newest 256 stay. A used ID is never accepted again: a retired one returns `proposal_retired` or `run_retired`. The journal remembers up to 262,144 such IDs. `REFUSED` with `proposal_limit` and `dispatch_count: 0` means that the full segment could not be closed. Nothing was sent, and the session stays usable. [Journal](../src/action.rs)

## Refusals and stalled calls

Read `error_detail.stage` and `error_detail.reason` for launch and action failures. Fix invalid queries or cursors on the owning connection. For executable or window identity failures, refresh discovery and select an eligible owned process. Profile refusals require an authorized source root and separate runtime storage. A failed initialization calls for the installed identity and doctor checks. [Install checks](AGENT_INSTALL.md#check-the-wheel-installation-identity)

A private display probe that cannot establish availability returns `LAUNCH_FAILED` with `display_reservation_unavailable`. Use the launch remedy and sanitized `open_attempt`. If cleanup is unproved, preserve custody and follow the cleanup remedy. On an owned Browser, attachment loss, `stale_target` or `retired_session` can return `REFUSED` with `inspect_session`. Inspect the reported `browser_observe` or `browser_input` stage and read the delivery status before choosing another action. [Launch and Browser evidence](../MAP.md#promises)

A terminal refusal can still report delivery. Check the effect and application readback before retrying. Preserve request and proposal IDs, terminal status and redacted evidence in an issue report. [Report a problem](../README.md#report-a-problem)

The transport projects the top-level `next_action` and `retryable` pair for mapped reply codes. Read any operation-specific hints in `result` and `error_detail` as well. Verify the projection and inventory with `python3 -IB tools/tool_map.py --check`. The installed smoke checks transport profiles, native gesture disposition, clone removal and redacted artifact scans. [Tool map](../contracts/tool-map.v1.json) · [Reply projection](../standpoint/control.py)

<!-- BEGIN TOOL MAP REFUSALS -->
`tools/list` supplies self-contained input schemas. Resolve `$ref` within each tool's schema. For `-32602`, use the reply's field path and `next_action`.

**`standpoint_run`** Use the evidence policy and route limits in result.run. CDP document proof requires an issued link or submit click (link_or_form) or Enter in a focused form field (form_enter), with a verified document transition. CDP activation state proof (handled_form_submit) requires a submit click on a form with an enabled single-select control, a trusted, default-prevented submit, a same-target focused postcondition and stable local feedback. Unsupported activation expectations fail before input with unsupported_expectation. Network requests alone supply no proof. A CDP click with expect delivery is sent without proof, on any control that takes a click and is not a text field. Its step is always UNPROVED, with native_outcome delivered, and never counts in verified_prefix. It stops the Run unless its wait_until was unmet before the click (else condition_already_met, not sent) and is met after it in the same document. The condition proves a page state, not that the click caused it. In Browser and Program Runs a press may only be the first step. After it a Run may wait, assert, scroll, click into a text field (expect state), type into one (expect value) and use its editing keys: ctrl+a, ctrl+shift+home, left, right, home, end, backspace, delete, ctrl+z and ctrl+y (expect state). A later press stops the Run with look_first and dispatch_count 0. It works as the first step of a new Run on a fresh observation. The page waits appears and text_stable need a Browser and a wait step or a click that expects delivery. A wait step sends no input. Neither proves an earlier input. result.receipts[].matched returns what they matched. A match present when the wait began, or outside the container, never counts. They stop with wait_unmet, ambiguous_target, container_lost or rotated_document. Only sessions in result.run.serial_sessions support serial plans. The native owner verifies the guest and the exclusive console. Use the session target and send Ctrl+D last at an empty prompt. The fields chain, skill, settlement and max_in_flight are reserved. Omit them from requests.

| Reply or symptom | Retryable | Next action |
|---|---|---|
| `-32602` | yes | Use the error path and expected input to repair the request. Refresh tools/list for the accepted forms. |
| `REQUEST_ID_CONFLICT` | yes | Look up the original with its exact arguments. Use a fresh ID only for new work. |
| `HOLD` | yes | Poll the original request within a deadline and inspect the owned session state. |
| `active_session_limit` | no | close_session_and_submit_new_request |
| `display_range_exhausted` | no | close_session_and_submit_new_request |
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
| `read_result_observation` | no | Read result.observation, then act with this reply's context. The effect is unproved and can still appear later. |
| `changed_at_point` | no | The pressed control reacted and may have taken focus. Type if the new view shows an editable field with focus, or look again. Do not press again. |
| `changed_elsewhere` | no | The window changed after the click. Look at the result.changed boxes in the new picture, judge whether this is the effect you wanted and go on from there. Do not repeat the click. |
| `INPUT_UNCERTAIN` | no | Stop input and recover the original terminal before issuing another action. |
| `UNCERTAIN_OUTCOME` | no | Recover the original result and inspect application state without replaying input. |
| `RUN_REPLY_UNCERTAIN` | no | Call standpoint_run in rejoin mode with the original run_id on the owning connection. |
| `CLEANUP_UNPROVED` | yes | Retain custody. Check owned resources and retry close on the owning connection. |
| `viewer_not_ready` | yes | Check the saved viewer and guest viewport bridge. |
| `foreign_endpoint_binding` | no | Refresh the saved endpoint and match the live host, run and session. |
| `retired_session` | no | Select a current owned session before sending a proposal. |
| `stale_endpoint_revision` | no | Refresh the saved record and use its current revision. |
<!-- END TOOL MAP REFUSALS -->

## Provisioned VM console

A prepared graphical VM uses task-free `standpoint_session_open` and guest raster readback. A saved VNC or SPICE console uses the separate endpoint MCP. Verify the pinned viewer, guest bridge and live binding, then use `endpoint_status`, `endpoint_observe` and `endpoint_propose`. Rejoin a lost reply with the original proposal and binding. Detach and require `live: null`. Verify guest liveness separately. [Viewer setup and detach](../README.md#viewer-origin-for-vm-consoles)

A [prepared serial VM](AGENT_INSTALL.md#open-a-prepared-vm-over-headless-serial) returns `text_screen`. After open, call `standpoint_capabilities` again. Use `standpoint_run` only if the session ID appears in `result.run.serial_sessions` and `result.run.min_room_ms.serial` is present. The list includes only live prepared QEMU sessions with a verified native owner and guest. When none qualify, `blockers` includes `serial_run_unavailable`. The VM `guest` lane still describes individual proposals. Use observe, propose and wait for an available legacy console.

For a serial plan, take the opaque context from the latest observation. Set each step's `target` to `{"kind":"session"}`. Use `type` with `expect` set to `{"kind":"value"}` for `true`, `false`, `count` or `echo` followed by a space and a lowercase hexadecimal token of 16–64 characters. Then use `key` with `expect` set to `{"kind":"state"}` and `keysym` set to `Enter` to execute or `Ctrl+C` to clear. The guest must acknowledge each operation with its nonce. Read the next observation to check command output.

Send `Ctrl+D` only as the last step at an empty prompt. A verified `guest-serial-poweroff` requires a clean, reaped launcher exit, absent process group and released PTY. It provides no further input context. Keep the last session context for close. After `INPUT_UNCERTAIN`, keep input fenced, rejoin on the owning connection and close the session. If close returns `CLEANUP_UNPROVED`, retry close with a fresh request ID. The reservation remains held until removal is proved. [VM evidence](../MAP.md#promises)

## Release qualification

Verify the signed release tag or hosted asset attestation, checksums and runtime manifest before accepting installed evidence. The installed handshake and doctor must identify the tested revision. Use the same revision for the hosted report and smoke artifacts. [Install pins](AGENT_INSTALL.md#bootstrap-once)

Since v0.0.36, the hosted Linux `x86_64` workflow runs the installed offline smoke with `--skip-vm` for each published release and attests the published files [CITED]. Full installed exact-pair qualification requires the paired Lab run below. [Hosted release workflow](../.github/workflows/release-x86_64.yml)

For paired qualification, compare `git show HEAD:lab.lock` in Product with `git rev-parse HEAD` in Lab. Exact-release mode requires equality. Run the Lab runner with `--mode exact-release --scope full` against those immutable revisions. Record both commits, lock digests, case IDs, terminal statuses and exact artifact digests. A later Lab log commit needs the serial integration pin update and a fresh qualification run.

REL37 `lab.lock` pins `7d4272136b1bbc48014d7096161c6229fd7d84c4` [MEASURED]. Lab receipt `d3d4fcf` records `standpoint-0.0.37-cp312-abi3-linux_aarch64.whl`, RECORD and an extracted-wheel MCP handshake at Product `e8b622d` [CITED]. Installed exact-pair and matched throughput qualification for REL37 are absent. [Release notes](../CHANGELOG.md#0037--2026-12-20) · [Install and release evidence](../MAP.md#promises)

For each issue, record the parent failure or an independently planted contrast, the candidate result and observable effect or refusal, and cleanup. An accepted fixture can substantiate its case and environment. Installed or hosted status requires a receipt for that route and revision. [Open issues](../README.md#support)

### Release symbols

The hosted Linux release stages `build-identity-<arch>.json`, `standpoint-unstripped-<arch>.tar.zst` and `standpoint-debug-<arch>.tar.zst`. To produce the same assets offline, run `python3 -IB install/linux/release.py --symbols --out <directory> --wheelhouse <directory>` with Binutils and Zstandard available. The release manifest, wheel and installer remain usable on their own. Verify the optional downloads against the architecture's `SHA256SUMS` file or the attested `SHA256SUMS-x86_64`.

The identity manifest records the commit, architecture, GNU build IDs and SHA-256 digests for the installer, viewer, embedded host and CPython extension. It also records the exact DWARF-removal command and the reproduced digest. The unstripped archive retains the compiler's ELF symbol table. The debug archive pairs each `.debug` file with a copy of the runtime ELF carrying its GNU debug link. Keep those pairs together when opening the linked copy in a debugger. The detached links keep the shipped runtime bytes intact. Release verification replays the strip command, checks the debug-link CRCs and scans the symbol files for private build strings.
