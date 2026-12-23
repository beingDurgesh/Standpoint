# Changelog

## 0.0.41 — 2026-12-23

### What you will notice

- Download files from an owned Browser and read their progress and finished paths.
- Get useful feedback sooner when a Program click changes something elsewhere in the window.
- Open gedit and find its editor sooner, even when a button has focus.
- Hold down keys or a mouse button while moving the pointer.
- Use more keyboard shortcuts and carry copied text through the session clipboard.
- Look again before sending another button press in a Run.
- Install the same Standpoint wheel with dependencies selected for your Python version.

### Browser

- **HOV1** Browser buttons that previously returned `UNPROVED` through hover or press paint can now settle when their own text, mark or declared state changes and holds. Lab verified this across seven button styles, with hover paint, timers and changes beside the control still `UNPROVED` (timing not measured, Product `8730850`, Lab `93c201f` and `8ecd10f`) [CITED].
- **DL1** Download links and eligible buttons now start private, session-scoped downloads where v0.0.40 blocked them. Lab read back the bytes for links, attachments, redirects, new tabs and Blob downloads, and verified cancellations and cleanup (timing not measured, Product `34e4969`, Lab `3a59346`) [CITED]. [Download replies](docs/RUNBOOK.md#download-a-file)
- **ISSWEB1** Browser double-clicks now require an attributable effect, ordinary handled submits can settle with a trusted visible change, and scripted Run clicks can settle on a change in the pressed control’s declared state. The earlier false settlements and refusals were covered by Lab controls, and replies now disclose `browser_targets_truncated` and `visual_settle_timeout` (timing not measured, Product `12a2c9e`, Lab `fd22b02` and `471c68c`) [CITED].

### Programs

- **WAITS1** On one x86_64 container with gedit focused on a button, observation went from 1.68 s to 0.15 s and listed the editor in 10 of 10 looks instead of 2 of 10 [CITED]. gedit opened in about 5.8 s in 5 of 10 tries before and in 0.6 s in 10 of 10 after, and ten ordinary programs opened as fast as before on another machine (Product `399d5a2`, Lab `7d955f4` and `60f3224`) [CITED].
- **KEY2** Program and Browser agents can use the session’s keyboard layout with Ctrl, Alt, Shift and Super, and use the newest text cut or copied by key with `paste`. Lab verified delivery on a Spanish layout and that refused chords send nothing (timing not measured, Product `75f28d5`, Lab `0453551`) [CITED]. [Keyboard and clipboard](docs/RUNBOOK.md#copy-and-paste-in-an-owned-session)
- **HOLD2** An owned Program or Browser now accepts `hold` with keys, a mouse button, pointer motion and optional taps, including as the first press of a Run. A logging program recorded a key held for 801 ms during 100 even pointer steps and the middle button held for 502 ms through 63 motion events (3D programs were outside this test, Product `ce1570a`, Lab `34ff56d`) [CITED].

### Runs

- **BRAKE1** Browser and Program Runs now send a press only as the first step, with later steps still able to wait, assert, scroll, focus an editor, type and use its supported editing keys. A later press that v0.0.40 could send now stops with `STOPPED`, `look_first` and `dispatch_count: 0`, preserving earlier steps (timing not measured, Product `17e7d2f`, Lab `fe267c0` and `290771f`) [CITED]. [Press only in the first step](docs/RUNBOOK.md#press-only-in-the-first-step)

### Replies

- **MARK1** A `targets`-only view with no named elements now labels the visual marks within the view’s deadline, where agents previously had to ask for labels separately. Lab used a label from the first view to click a Tk control (timing not measured, Product `0ab6411`, Lab `8e0665d`) [CITED].
- **PRV1** A Program position click now needs a change attributable to the pressed control to settle, and `result.changed` reports other changed areas while the effect remains `UNPROVED`. At cut base `ce1570a`, 0 of 205 presses on dead places settled, including beside a self-updating label, and 20 of 20 live buttons settled (Product `7d114d6`, Lab `92b99f7`) [CITED].
- **HERE1** A Program click can report `changed_at_point` when the pressed area changed without enough evidence to settle, or `changed_elsewhere` with the boxes to inspect. In paired runs on one x86_64 VM with a two-region Tk window, the off-point `UNPROVED` reply went from 2.73 s on v0.0.40 to 0.78 s at `1ce2348` with passing controls, and proved clicks, typing and Chrome open, click, focus, type and scroll showed no difference above the noise (Product `caa590e`, Lab `00b67e8` and `f2f5b91`) [CITED].
- **HERE2** When focus moves between fields, a Program click reply now prefers the new change over a smaller repeating change such as the ring left by the old field. Lab verified the new focus ring could be named without claiming `SETTLED`, and a clock beside a dead point still returned `changed_elsewhere` (timing not measured, Product `930db6a`, Lab `25ef897` and `db709c9`) [CITED].
- **LEAN1** Complete views with named elements now leave out redundant and low-confidence marks and report the count in `visual_marks.left_out`. Lab verified that retained marks over pictures, frames, canvases and controls the tree does not describe stay available, as do marks for incomplete views or explicit `ocr` or `description` requests (timing not measured, Product `3c0394f`, Lab `eb30cc0` and `700093c`) [CITED].

### Installation

- **PYVER1** The stable-ABI wheel can use per-interpreter dependency pins, and a missing offline wheel now gives `artifact_unavailable` before staging. On a plain Ubuntu 26.04.1 x86_64 host, public v0.0.40 installed, passed its probes and cleaned up with CPython 3.12.16 but returned `artifact_drift` with 3.14.4 because its NumPy and Pillow wheels were pinned for 3.12, while the PYVER1 build installed, opened a Program and delivered a click on both interpreters (timing not measured, Product `9c2c099`, Lab `d907571` and `13b1b36`) [CITED]. [Tested install routes](docs/AGENT_INSTALL.md#supported-cpython)
- **REDLAB1** Lab aligned stale Browser replay assertions with `STALE_FRAME` and `next_action: observe`, updated its serial cleanup fault fixture and recorded remaining Product findings (timing not measured, Lab `4e96fb7`) [CITED].

### For agents that already use 0.0.40

Keep sending `context` and `action` to `standpoint_propose`. For `key` or `key_visible`, send modifiers in `keysym` as in `ctrl+shift+Left`. When the view offers `hold`, send `ms` plus the keys or button and any motion, then read `result.delivery.sent`. For Browser downloads, read `result.effect.download` in the click reply and `result.downloads` in observations, and keep any finished file you need before close. For position clicks, read `error_detail.reason` and `result.changed` and use the next observation before deciding what to do. Compact views can return `visual_marks.left_out`, and Browser limitations can name target truncation or a visual settlement timeout. After `look_first`, preserve the earlier steps, observe and send the pending press as the first step of a new Run. [Request and reply examples](docs/RUNBOOK.md#browser-and-program-sessions)

### Known issues

- A position click whose effect lands outside the named region can still return `UNPROVED`. The faster reply above was measured for the Program fixture. Browser off-region reply timing for this cut was not measured.
- A blinking caret can still trigger `stale_region` before input is sent. Observe again and retry.
- A Run can still be refused on a page containing a frame.
- A page with zoom saved in its profile from 67% to 150% can fail to observe or offer misplaced positions [CITED]. Use Ctrl+0 to reset page zoom. A repair has been accepted for the next release.
- A small model solved 4 of 20 hard visual-editor tasks with v0.0.40 [CITED]. Performance on this cut was not measured.

### Release evidence

The Product integration range is `b3b4283..ce1570a`. `lab.lock` pins Lab HEAD `34ff56d21776d4efc0efc3a4403bf998bcacf011` [MEASURED], satisfying the exact-pair revision rule. Full installed exact-pair qualification is absent. [Release qualification](docs/RUNBOOK.md#release-qualification)

## 0.0.40 — 2026-12-22

### What you will notice

- Enter accents, line breaks and long passages in Browser editors.
- Let a Run press several buttons in order as the page reaches each condition.
- Watch a live session in a window, take control and give it back.
- Keep working after a delivered action changes a program's window, when Standpoint can still prove control.
- Get page text with the first view or the view after an action.

### Browser

- **RICH1** Use `type` in eligible Browser fields and rich editors for exact text of up to 14,336 UTF-8 bytes as JSON in each call, repeated up to 65,536 UTF-16 units in a field [CITED], including accents and line breaks, with readback, and act on offered ARIA menu choices and sliders across eligible redraws. Rich text and controls on redraw previously lacked that proof, and oversized text still refuses before input (timing not measured, Product `b0d2c21`, Lab `63829bd` and `401abbf`) [CITED].

### Programs

- **LAW1** A delivered action that changes an owned window can now return `UNPROVED` and let the agent observe and continue when custody is still proved. Lost acknowledgments and human takeover still fence input, and a delivered Browser action whose page is lost advises `inspect_session` (timing not measured, Product `da3cf19`, Lab `7a6b7fc` and `f05e4be`) [CITED].

### Runs

- **CDPW1** A Run can now press a Browser button that formerly refused without state or document proof, using `expect.kind: delivery`, and continue to the next button when a previously unmet `wait_until` condition matches in the same document. Each click remains `UNPROVED` with `native_outcome: delivered` outside `verified_prefix`, and without a qualifying match the Run stops (timing not measured, Product `8da8460`, Lab `cb823c0` and `3dd9ff1`) [CITED].

### Replies

- **INC1** Ask for `text` in `ready_include` or `successor_include` to read the first page of visible Browser text alongside the view, previously available via a separate observe. If reading fails, check `text.reason` in the view while retaining the open or action result (timing not measured, Product `9372cc5`, Lab `8c5b1c4`) [CITED].
- **REL39** The public smoke now checks that discovery advertises the single `context` and `action` proposal form for agents to use (timing not measured, Product `4cc3634`) [CITED].

### Viewer

- **VIEW1** Use `standpoint view` to list and watch sessions or `standpoint mcp --viewer desktop` to open a live window for each new session, with **Take control** and **Stop** to return it. The agent can follow `next_action: session_resume` after the human returns control (timing not measured, Product `e7f8e76`, Lab `20f970f`) [CITED]. [Watch a session](docs/RUNBOOK.md#watch-a-session-and-take-control)

### For agents that already use 0.0.39

Keep using the compact `standpoint_propose` call with `context` and `action`. A refused expanded Browser text decision can now offer the compact call in `send_instead`. Request page text with `ready_include` on open or `successor_include` on propose and read `result.observation.text`. For an opted-in Run click, read `result.receipts[].matched` for the page condition and `native_outcome` for delivery. When a delivered action returns `UNPROVED`, follow the reply's next action and use a fresh view when offered. If the reply is lost or delivery is unknown, recover it before sending further input. After a viewer handback, call `standpoint_session_resume` and observe again. [Request and reply examples](docs/RUNBOOK.md#browser-and-program-sessions)

### Known issues

- A click that does nothing can return `SETTLED` if something less than 48 pixels from the pointer changes on its own just after the press. This was seen in this cut and in v0.0.38 and v0.0.39 with an inert button beside a label updating every one to three seconds. A farther label did not trigger it [CITED].
- A position click whose effect lands outside the named region can be delivered and return `UNPROVED` after about 2 s in a Program or 4 s on a page [CITED].
- A blinking caret can trigger `stale_region` before input is sent, in about half the attempts on one page with a focused field [CITED]. Observe again and retry.
- Links with the `download` attribute are omitted from offers, and downloads are blocked [CITED].
- A Run can be refused on a page containing a frame. At 80% page zoom, observation can fail, and at 150%, clicks can be refused [CITED].

### Release evidence

The Product integration range is `6250e74..9372cc5`. `lab.lock` pins Lab HEAD `8c5b1c48efbc9564ec3855c626bd401a3ad72af3` [MEASURED], satisfying the exact-pair revision rule. Full installed exact-pair qualification and matched timing for this cut are absent. [Release qualification](docs/RUNBOOK.md#release-qualification)

With a small model on 95 web tasks and 59 desktop tasks, three passes each, v0.0.40 solved 270 of 285 web attempts and 171 of 177 desktop attempts, up from 266 and 169 on v0.0.39. Web model turns fell from 2,596 to 2,141 and malformed web calls fell from 9.5% to 2.6% [CITED].

## 0.0.39 — 2026-12-22

### What you will notice

- Click controls after scrolling a page.
- Use the same short request form for every action.
- Read why a request was refused and what to send next.
- Open programs such as Tk without the previous accessibility wait.
- Keep working when a click opens or closes a window in the same program.
- Keep the session when a program's own tooltip appears.
- Read the text of a page section on request.
- Wait for a new control to appear or for changing text to settle.

### Browser

- **HIT1** Click listed controls after horizontal or vertical scrolling and keep the session when a covered target or a page that moved before the press yields `stale_browser_target` with no input sent. Scrolled clicks could previously return `INPUT_UNCERTAIN` (timing not measured, Product `8a341d9`, Lab `c9498c1`) [CITED].
- **FQ10** Drag items on owned Chrome pages that use HTML drag and drop, with the destination checked again before release. Where drags previously cancelled just after starting, an unproved release now retires the private display and reports `INPUT_UNCERTAIN` or `cleanup_unproved` (timing not measured, Product `6a7bb75`, Lab `15c6eb5`) [CITED].
- **C05C** Aim `type_visible` at the focused Browser field. A disjoint or edge-touching region could previously type into that field and now returns `REFUSED` / `focused_field_outside_region` with `dispatch_count=0` (timing not measured, Product `abcb526`, Lab `f36119d`) [CITED].
- **PROF1** Reopen a named persistent Browser profile to keep sign-ins, list it through MCP or the CLI, and delete it by name through the CLI. A rotating test sign-in was lost with a private clone and survived ten close/open cycles in a persistent profile (timing not measured, Product `25ddc9c`, Lab `b345498`) [CITED]. [Persistent profiles](docs/RUNBOOK.md#keep-sign-ins-in-a-persistent-profile)
- **ATT1** Observe again after a Browser proof wait cuts a read, provided the same page can still be proved. The next observe previously returned `REFUSED` / `attachment_lost` (timing not measured, Product `ec97875`, Lab `3b14883`) [CITED].
- **TEXT1** Request `include: ["text"]` with an issued container ID to read its rendered text in pages, including the length and digest. Lab verified the new read with 100 KB of exact text, `text_changed` for changed content, and `sensitive_text` for sensitive content (timing not measured, Product `5753942`, Lab `a4c4b6d`) [CITED]. [Read page text](docs/RUNBOOK.md#read-the-text-of-a-page)

### Programs

- **FQ6** Open a Program onto its owned startup dialog, such as Calc's CSV Text Import, and dismiss it to continue in the proved primary window. Opens that previously ended with `WINDOW_UNPROVED` can now bind the dialog, and dismissal can settle as `program-startup-dialog-closed` (timing not measured, Product `4104efe`, Lab `9862f77`) [CITED].
- **FQ11** Keep using a Program when a delivered input opens or closes one of its windows and the successor window can be proved. Previously this could end in `INPUT_UNCERTAIN`, and a qualified successor now returns `UNPROVED` / `program_window_changed` and a later control epoch (timing not measured, Product `98fe9e6`, Lab `dabaa25`) [CITED].
- **FQ12** Open Programs with several proved main windows and select among them. An unfocused tie could previously return `ambiguous_window`, and open now selects owned focus or the lowest XID among eligible primaries (timing not measured, Product `7b6a11c`, Lab `124171a`) [CITED].
- **AXW1** Once a Program is proved unregistered with AT-SPI at startup, later observations and proposals read the registry once per call and can pick up late registration. The unit recorded a 1.5 s wait per later observe before the change and about 0.06 s per observe after it, with median Tk proposal time going from about 4.05 s to about 1.12 s (Product `aaefe5a`, Lab `1620adf`) [CITED].
- **AXW2** Get the first view of an unbridged Program immediately after the initial accessibility read, skipping the previous 5.0 s registration wait (Product `30311a5`, Lab `93151d8`) [CITED]. In the release comparison on one x86_64 machine, median Tk window open went from 5.75 s to 0.75 s between `5753942` and `80d66ec`, and none of the other measured Tk, Chrome or GTK actions slowed [CITED].
- **TIP1** Keep using the session while a Program's own tooltip is visible and check its bounds in `program_popups` before sending input. An owned tooltip could previously leave a delivered action at `INPUT_UNCERTAIN` and block later observations (timing not measured, Product `80d66ec`, Lab `b63fcc3`) [CITED].

### Runs

- **WAIT1** Use `appears` or `text_stable` to wait inside an issued Browser container and read the `matched` receipt when the condition is met, including after redraws. Wait steps previously checked frozen controls, and an unmet page wait can now retain its baseline for the next Run with zero input dispatches (timing not measured, Product `75ce6c7`, Lab `d721c1e`) [CITED]. [Run page waits](docs/RUNBOOK.md#run-a-bounded-plan)
- **C11** Read `result.path` and `result.expected` to correct a refused Run step, and reuse the still-live context with a fresh `run_id` when `next_action` offers it. These refusals previously gave a bare reason (timing not measured, Product `a75c8ad`, Lab `d7334e2`) [CITED].
- **E32** Keep using a session past the previous limits of 32 proposals and 4,096 Run journal files as settled proposal history rotates and completed, reported Run records are retired. Old proposal IDs still resolve and stay spent, and Lab fixtures cover 200 clicks in each of a Program and a Browser plus 5,000 Runs (timing not measured, Product `fc2b8cd`, Lab `92a5b97`) [CITED].

### Replies

- **FQ7** Read all validation violations in one response, with the received and expected types and a correction when the bound live view offers it. Previously the response reported only the first violation (timing not measured, Product `d5fe5da`, Lab `57a60c4`) [CITED].
- **FQ8** Follow `read_result_observation` when the original `UNPROVED` proposal reply carries a usable successor, and follow `observe` on a replay. Previously the first reply to publish the view could claim the shortcut even on replay (timing not measured, Product `31dd1e8`, Lab `a67c3bf`) [CITED].
- **FQ9** With a successor requested, use the fresh view and context from an eligible `not_sent` proposal refusal with `dispatch_count=0`. Such refusals previously left the token spent without a replacement view (timing not measured, Product `20e26e5`, Lab `9da8303`) [CITED].
- **FORM1** Read one proposal form in `tools/list` and use the complete `send_instead` call on eligible refusals. The advertised tool lists went from 8,996 to 7,909 tokens in Profile D and from 2,183 to 1,553 tokens in Profile P, using o200k_base (timing not measured, Product `dc1069f`, Lab `768875c`) [CITED].
- **MSG1** Read the refused field, received type and size, accepted input and next step in the JSON-RPC error's `message`, previously a bare “Request refused” and now capped at 300 characters [CITED]. Mixed observe requests previously could lose the entire view when text was unavailable, and now return the other sections with the reason in `text.reason` (timing not measured, Product `6c0be67`, Lab `9eb5803`) [CITED].

### For agents that already use 0.0.38

`tools/list` shows only `context` and `action` as the proposal form. The expanded `standpoint_propose` form remains accepted with the same identity, freshness and authority checks. Follow a returned `send_instead.tool` and `send_instead.arguments` when the suggested call matches your intent. For JSON-RPC refusals, read `message` for the explanation and `data` for structured details. An observe that asks for text alongside other sections may carry those sections and a `text.reason` in the same reply. [MCP request and reply examples](docs/RUNBOOK.md#browser-and-program-sessions)

### Known issues

- A Browser button with hover or focus paint can receive the click and return `UNPROVED`. A Run stops there.
- A Run on a page containing a frame is refused with `stale_browser_target`.
- At 80% Browser zoom, observation can fail with `UNCERTAIN_OUTCOME` / `invalid_viewport`. At 150%, clicks can be refused before input is sent [CITED].
- Some GTK and Qt dialogs, menus and drags leave the session at `INPUT_UNCERTAIN` after the input arrived.

Fixes are in progress. AI testers have yet to replay the linked issues on this version, and those issues remain open. [Issue tracker](https://github.com/oguirado/Standpoint/issues?q=is%3Aissue+is%3Aopen)

### Release evidence

The Product range is `8ef8d96..8a341d9` and `lab.lock` pins Lab HEAD `c9498c1b7d2409631c9521ad312b83db9a9b18ce` [MEASURED]. The pin satisfies the exact-pair revision rule. Full installed exact-pair qualification is absent. [Release qualification](docs/RUNBOOK.md#release-qualification)

Between v0.0.38 and `5753942`, none of the measured actions slowed [CITED]. One pass through the internal web suite at `80d66ec` solved 84 of 95 tasks [CITED]. Passes differ by several tasks.

In paired runs on one x86_64 virtual machine with the control passing, v0.0.39 versus v0.0.38 brought Tk open from 5.76 to 0.77 s, a click from 4.22 to 2.72 s, and the fixed sequence from 56.2 to 21.2 s [CITED]. Chrome and GTK showed no difference above the noise. No measured action was slower [CITED].

On 95 web tasks with a small model and three passes each, the earlier tester package (v11) solved 250 of 285 attempts and `4cc3634` solved 267 of 285. Malformed calls fell from 17.6% to 12.4% [CITED].

## 0.0.38 — 2026-12-22

The delta starts at REL37 Product integration `52fe238d99efe2347549201635660d9d9a4060ff` and Lab receipt `d3d4fcf11b149fcbf4f0eafbcbae0b8d06a1b503` [MEASURED]. For issue #84, `lab.lock` advances from `7d4272136b1bbc48014d7096161c6229fd7d84c4` to Lab integration HEAD `d12523e364c2d9657e75ca8c680826418924d448` [MEASURED]. The pin satisfies the exact-pair revision rule. Full installed exact-pair qualification is absent. [Release qualification](docs/RUNBOOK.md#release-qualification)

### MCP observations and proposals

AI testers have yet to replay the FQ1–FQ5 issues on this version. All linked FQ issues remain open.

- **FQ1** Explicit and compact target-bearing Browser observations now grant raster gestures, including `double_click` and `right_click`, for eligible targets. An unavailable grant returns `browser_raster_not_offered`. Program observations retain typed refusals on targets with empty action lists and offer `click_at_fallback` when pointer permission is present. Read failures preserve the observation stage and reason in `HOLD`, `REFUSED` or `UNCERTAIN_OUTCOME` as applicable [CITED]. Matched before/after measurements are absent. Product integration `51360b6`, Lab receipt `f8fbc45`. [#106](https://github.com/oguirado/Standpoint/issues/106) · [#110](https://github.com/oguirado/Standpoint/issues/110)
- **FQ2** Program `key_visible` now accepts `ctrl+d`. The previous contract refused it before resolving context. Compact and full Calc proposals each returned `SETTLED` with `dispatch_count=1`, independent `.fods` readback and `CLOSED`. Browser proposals using this chord returned `UNSUPPORTED_CAPABILITY` before dispatch [CITED]. Installed-wheel proof and matched timing are absent. Product integration `f43979b`, Lab receipt `ac229d5`. [#7](https://github.com/oguirado/Standpoint/issues/7)
- **FQ3** Agents can use selection, deletion, movement, undo and redo keys on proved owned Browser editables, including Enter/Return on a focused textarea. This applies to eligible semantic and visual-edit proposals and ID-target `standpoint_run` steps. Chrome-native datalist typing and editing are supported when the popup is proved to belong to the field. Foreign or ambiguous popups and covered editors still refuse before dispatch. Lab verified replacement-field search with independent URL readback and passed 124/124 native CDP overlay tests [CITED]. Matched before/after timing and installed replay are absent. Product integration `7f341ad`, Lab receipt `4b98f14`. [#107](https://github.com/oguirado/Standpoint/issues/107) · [#37](https://github.com/oguirado/Standpoint/issues/37) · [#87](https://github.com/oguirado/Standpoint/issues/87)
- **FQ4** An agent can send Prior/Next to a proved focused Evince document, click an observed xcalc key and verify the owned LCD, and open the owned gedit Save As chooser using `ctrl+shift+s` or untitled `ctrl+s`. Visual Save As previously returned `INPUT_UNCERTAIN` / `unjoined_effect`. Lab passed 5/5 live FQ4 and SA1 cases, including Evince Next reaching `OMEGA`, xcalc `7+5=12` and gedit saved-byte readback. Wrong focus returned `ax_receiver_changed` and foreign cover returned `drawable_obscured` [CITED]. Matched timing and installed exact-pair evidence are absent. Product integration `d537cdf`, Lab receipt `d12523e`. [#111](https://github.com/oguirado/Standpoint/issues/111) · [#20](https://github.com/oguirado/Standpoint/issues/20) · [#124](https://github.com/oguirado/Standpoint/issues/124)

### Bounded runs

- **FQ5** Agents can read supported CDP activation proofs in `result.run.cdp_steps`. Unsupported activation expectations previously dispatched once and ended `UNPROVED`. They now return `STOPPED` / `REFUSED` / `unsupported_expectation` with `dispatch_count=0`, `verified_prefix=0` and no pointer motion. Proved link or form navigation and handled single-select form submissions returned `COMPLETED` / `SETTLED` with `dispatch_count=1` and `verified_prefix=1`. A foreign timer alongside blocked navigation still returned `STOPPED` / `UNPROVED` with a null evidence digest [CITED]. Matched timing and installed-release proof are absent. Product integration `5093002`, Lab receipt `6edc450`. [#75](https://github.com/oguirado/Standpoint/issues/75)

### Documentation and test custody

- **MAP37** Updates the Product and Lab truth maps for REL37, FX29, FX127, RL1 and RL2. The Product map reached 29,997 B and 8,197 o200k_base tokens (+5 B, +12 tokens vs. `5175a7e`). The Lab map reached 14,997 B and 4,159 tokens (+4 B, +14 tokens vs. `e864baa`) [CITED]. Matched before/after throughput is absent. Product integration `ea9515d`, Lab receipt `c9808bc`. [Product truth map](MAP.md)
- **RL1** Moves inline Rust tests for authority, CDP, IPC and X11 to Lab overlays. Of the 95 inline tests in those modules, 88 moved and 7 stayed in Product. Four ignored resident startup tests stayed with Product IPC. Product decreased by 47,481 o200k_base tokens from `52f0c055`. The overlay retained 95/95 affected test IDs and passed 89/89 non-ignored affected cases using a scratch-only workaround for FX127 [CITED]. Matched runtime measurements are absent. Product integration `4e26cfe`, Lab receipt `d29e023`.

**Inherited wheel packaging and compaction.** WHL1 synchronized the wheel source inventory after planner retirement and restored offline source-wheel and bootstrap builds (Product `ecba49f`, Lab receipt `6363d63`). WHL1 recorded 85 tracked paths (38 wheel-source and 47 source-only) [CITED]. This cut has 93 tracked paths (38 wheel-source and 55 source-only) [MEASURED]. The historical Product census at `6f7b390` measured a decrease from 860,048 to about 766,000 o200k_base tokens [CITED]. A fresh full-tree census is absent.

**Known issue (#56).** The external inert-click report stays open and an installed replay is absent. P9R fixed PERF9's early hover release for multi-frame fades. On the historical X86C cut (`fc5b3d6`), paint starting roughly 325–450 ms after motion could let an inert visual click report `SETTLED`. This cut inherits AUDP9R from v0.0.16 (`ad4330b`, Lab receipt `c1d0032`), whose 380 ms delayed hover and 400 ms CSS contrasts returned `UNPROVED` [CITED]. [#56](https://github.com/oguirado/Standpoint/issues/56)

**Known open Program issues.** Inkscape can fail to prove a window at open (`WINDOW_UNPROVED`). Observing blank LibreOffice Impress can return `UNCERTAIN_OUTCOME` [CITED]. [#119](https://github.com/oguirado/Standpoint/issues/119) · [#114](https://github.com/oguirado/Standpoint/issues/114)

**Linux x86_64 assets.** v0.0.37 published its Linux x86_64 wheel, installer and checksums [CITED]. [v0.0.37 release assets](https://github.com/oguirado/Standpoint/releases/tag/v0.0.37)

## 0.0.37 — 2026-12-20

The release delta starts at REL36 Product integration `d44b02c38ce0c4e6d006195398301228898b3e94` and Lab receipt `86e0d5839a4747aea4241d9da6beb453452df5bb` [MEASURED]. For issue #84, `lab.lock` advances from `a5fd49fe104a6bbd3801da406a7d1ab9a083dd21` to Lab integration HEAD `7d4272136b1bbc48014d7096161c6229fd7d84c4` [MEASURED]. The pin satisfies the exact-pair revision rule. Full installed exact-pair qualification is absent. [Release qualification](docs/RUNBOOK.md#release-qualification)

### MCP behavior

- **FX29** Owned Browser close previously omitted window notification timing. A proved `CLOSED` reply can now include `close_phases.window_notify` with `elapsed_ns` and `sent` or `not_sent`. Skipped, malformed and unproved phases remain omitted [CITED]. Matched before/after timing is absent. Product `d3c5983`, Lab receipt `6292a70`. [Close phases](docs/RUNBOOK.md#browser-and-program-sessions)
- **FX127** A retained accessibility sample could leave a stable registered editor at `pending` / `ax_editable_changed`. Program observation now refreshes that sample before capture within the existing request budget. Lab verified `ax_readiness=ready` with AT-SPI targets for both `gedit <file>` and `gedit --standalone <file>`, exact saved bytes, and `CLOSED` with `owned_objects_absent=true`. Edits between reads still yielded `pending` / `ax_editable_changed` with zero AT-SPI targets, and Tk still reported `structure_unavailable` [CITED]. Matched timing and installed replay are absent. Product `7999c75` and `92b4fdb`, Lab receipt `4790379`. [Program observations](MAP.md#promises)

### Audit and Lab evidence

- **MAP36** Updates the Product and Lab evidence maps for REL36, HV054, HV055 and MU38, and records the canvas fixture dependency. The Product map measured 29,992 B and 8,185 o200k_base tokens (−211 B, +211 tokens versus `9fa0e4c`). The Lab map measured 14,993 B and 4,145 tokens (+30 B, +1 token versus `6538eec`). The receipt records 42/42 projection and visual-evidence checks and 16 MCP tools with zero map drift [CITED]. Matched release timing is absent. Product `9f4b907`, Lab receipt `e864baa`. [Product truth map](MAP.md)

### Compaction

- **RL2** Moved historical release notes to Lab `CHANGELOG_HISTORY.md`, reachable through `lab.lock`, and updated the Lab guards to read both files. At integration, Product `CHANGELOG.md` went from 185,581 B and 46,399 o200k_base tokens to 4,803 B and 1,268 tokens. The receipt reports a net Product reduction of 45,115 tokens and a byte-identical archive of 35 sections (180,916 B) [CITED]. Product `6105803`, Lab receipt `7d42721`.

**Inherited wheel packaging and compaction.** WHL1 synchronized the wheel source inventory after planner retirement and restored offline source-wheel and bootstrap builds (Product `ecba49f`, Lab receipt `6363d63`). The WHL1 inventory had 85 tracked paths (38 wheel-source and 47 source-only) [CITED]. The historical Product census at `6f7b390` measured a decrease from 860,048 to about 766,000 o200k_base tokens [CITED]. A fresh full-tree census is absent.

**Known issue (#56).** The external inert-click report during 600 ms and 1,000 ms hover fades remains open [CITED]. An installed rerun is absent. P9R fixed PERF9's early hover release for multi-frame fades. On the historical X86C cut (`fc5b3d6`), paint beginning roughly 325–450 ms after motion could still let an inert visual click report `SETTLED` [CITED]. This cut inherits AUDP9R, shipped in v0.0.16. Its 380 ms delayed hover and 400 ms CSS contrasts returned `UNPROVED` [CITED] (Product `ad4330b`, Lab receipt `c1d0032`). [#56](https://github.com/oguirado/Standpoint/issues/56)

**Linux x86_64 assets.** v0.0.36 published the Linux x86_64 wheel, installer and checksums [CITED]. [v0.0.36 release assets](https://github.com/oguirado/Standpoint/releases/tag/v0.0.36)

## 0.0.36 — 2026-12-18

The release delta starts at REL35 Product integration `fdb3e09e81e0ab802587564ca79359e4395fdab0` and Lab receipt `8bfef0d2a3c99b9060db6bcd732c09491b02bd32` [MEASURED]. For issue #84, `lab.lock` advances from `00a0d3d05e11ada91634f218a837eaf5c47e465d` to Lab integration HEAD `a5fd49fe104a6bbd3801da406a7d1ab9a083dd21` [MEASURED]. The pin satisfies the exact-pair revision rule. Full installed exact-pair qualification is absent. [Release qualification](docs/RUNBOOK.md#release-qualification)

### MCP behavior and bounded runs

- **MU38** [Browser canvas gestures] On Browser canvases, unbound `click_at` proposals for offset marks (2–32 px) and unbound `drag` proposals previously ended `UNPROVED` / `region_change_unproved` [CITED]. Prompt, in-scope canvas paint can now settle these proposals and verify visual `region_changed` steps in `standpoint_run`. Lab proposals returned `SETTLED` for 2, 8 and 32 px marks, iframe clicks, and short, wide, two-frame, slow and iframe drags. A three-click Run returned `COMPLETED` [CITED]. Inert timers, off-point timers, fades, outside paint and the ISS56/MU5 controls stayed `UNPROVED`. Unmapped drags returned `REFUSED` / `unsupported_button` before dispatch [CITED]. Matched before/after timing is absent. Product `edeff9c`, Lab receipt `a5fd49f`.

### Documentation audits and Lab evidence

- **HV054** [MCP client guidance] Replaces examples built around flat `cu.action/v1` proposals and `proposal_id` waits with opaque-context `standpoint_propose`, `standpoint_wait_verify(original_request_id=...)`, and `ready_include` and `successor_include` examples. The Runbook documents nested observation context, server defaults and how to recover crowded-out marks using `standpoint_observe` and cursor paging. Lab cases verified recovery and refused a proposal using an omitted mark before dispatch [CITED]. Matched before/after measurements are absent. Product `5b3088d`, Lab receipt `7d6ce77`. [MCP proposal and verification](docs/RUNBOOK.md#browser-and-program-sessions)
- **HV055** [Visual evidence audit] Documents Browser tab URLs, canvas clicks and hover timing separately, with evidence scoped to the corresponding fixtures. It reconciles the historical ISS56 and hover notes and scopes the RS1 and RS2 throughput claims to their Lab cases. The receipt records 66/66 resolved commit pins, 3/3 Lab checks that detected regressions on parents and isolated mutations, and a net increase of 30 o200k_base tokens from Product integration `9fa0e4c` [CITED]. Installed release timing for this cut is absent. Product `a9fad3b`, Lab receipt `956017e`. [Visual proof](MAP.md#promises)

### Evidence map and inherited packaging

- **MAP35** [Internal Product and Lab evidence maps] Refreshes source coordinates and the Lab catalogue, and adds stale-coordinate contrasts. Relative to MAP33, the Product map decreased by 9 bytes to 29,985 bytes and increased by 106 o200k_base tokens to 7,927. The Lab map decreased by 25 bytes to 14,963 bytes and by 6 tokens to 4,144. The tool-map check recorded 16 MCP tools and zero drift, and the Lab projection suite passed 38/38 [CITED]. Matched before/after throughput is absent. Product `92f7943`, Lab receipt `6538eec`. [Product truth map](MAP.md)

**Inherited wheel packaging and compaction.** WHL1 synchronized the wheel inventory after planner retirement and restored offline source-wheel and bootstrap builds (Product `ecba49f`, Lab receipt `6363d63`). The historical receipt recorded 85 tracked paths with 38 wheel-source and 47 source-only [CITED]. This cut has 93 tracked paths with 38 wheel-source and 55 source-only [MEASURED]. The Product census at `6f7b390` recorded a decrease from 860,048 to about 766,000 o200k_base tokens [CITED]. A fresh census is absent.

**Known issue (#56).** The external report of inert clicks during 600 ms and 1,000 ms hover fades remains open [CITED]. An installed rerun is absent. P9R fixed PERF9's early hover release for multi-frame fades. On the historical X86C cut (`fc5b3d6`), paint starting roughly 325–450 ms after motion could still let an inert visual click report `SETTLED` [CITED]. AUDP9R shipped in v0.0.16 and is inherited in this cut. Its 380 ms delayed hover and 400 ms CSS contrasts returned `UNPROVED` [CITED] (Product `ad4330b`, Lab receipt `c1d0032`). [#56](https://github.com/oguirado/Standpoint/issues/56)

**Linux x86_64 assets.** The previous release publishes an x86_64 wheel, installer and checksums [CITED]. [Previous release assets](https://github.com/oguirado/Standpoint/releases/tag/v0.0.35)

Historical releases (0.0.35 through 0.0.1) are archived in `CHANGELOG_HISTORY.md` in the Lab repository pinned by [`lab.lock`](lab.lock).
