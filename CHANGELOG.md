# Changelog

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

**Linux x86_64 assets.** v0.0.37 published its Linux x86_64 wheel, installer and checksums [CITED]. Hosted qualification for v0.0.38 is absent. [v0.0.37 release assets](https://github.com/oguirado/Standpoint/releases/tag/v0.0.37)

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

**Linux x86_64 assets.** v0.0.36 published the Linux x86_64 wheel, installer and checksums [CITED]. Hosted qualification for v0.0.37 is absent. [v0.0.36 release assets](https://github.com/oguirado/Standpoint/releases/tag/v0.0.36)

## 0.0.36 — 2026-12-18

The release delta starts at REL35 Product integration `fdb3e09e81e0ab802587564ca79359e4395fdab0` and Lab receipt `8bfef0d2a3c99b9060db6bcd732c09491b02bd32` [MEASURED]. For issue #84, `lab.lock` advances from `00a0d3d05e11ada91634f218a837eaf5c47e465d` to Lab integration HEAD `a5fd49fe104a6bbd3801da406a7d1ab9a083dd21` [MEASURED]. The pin satisfies the exact-pair revision rule. Full installed exact-pair qualification is absent. [Release qualification](docs/RUNBOOK.md#release-qualification)

### MCP behavior and bounded runs

- **MU38** [Browser canvas gestures] On Browser canvases, unbound `click_at` proposals for offset marks (2–32 px) and unbound `drag` proposals previously ended `UNPROVED` / `region_change_unproved` [CITED]. Prompt, in-scope canvas paint can now settle these proposals and verify visual `region_changed` steps in `standpoint_run`. Lab proposals returned `SETTLED` for 2, 8 and 32 px marks, iframe clicks, and short, wide, two-frame, slow and iframe drags. A three-click Run returned `COMPLETED` [CITED]. Inert timers, off-point timers, fades, outside paint and the ISS56/MU5 controls stayed `UNPROVED`. Unmapped drags returned `REFUSED` / `unsupported_button` before dispatch [CITED]. Matched before/after timing is absent. Product `edeff9c`, Lab receipt `a5fd49f`.

### Documentation audits and Lab evidence

- **HV054** [MCP client guidance] Replaces examples built around flat `cu.action/v1` proposals and `proposal_id` waits with opaque-context `standpoint_propose`, `standpoint_wait_verify(original_request_id=...)`, and `ready_include` and `successor_include` examples. The Runbook documents nested observation context, server defaults and how to recover crowded-out marks using `standpoint_observe` and cursor paging. Lab cases verified recovery and refused a proposal using an omitted mark before dispatch [CITED]. Matched before/after measurements are absent. Product `5b3088d`, Lab receipt `7d6ce77`. [MCP proposal and verification](docs/RUNBOOK.md#browser-and-program-sessions)
- **HV055** [Visual evidence audit] Documents Browser tab URLs, canvas clicks and hover timing separately, with evidence scoped to the corresponding fixtures. It reconciles the historical ISS56 and hover notes and scopes the RS1 and RS2 throughput claims to their Lab cases. The receipt records 66/66 resolved commit pins, 3/3 Lab checks that detected regressions on parents and isolated mutations, and a net increase of 30 o200k_base tokens from Product integration `9fa0e4c` [CITED]. Installed release timing and hosted x86_64 qualification for this cut are absent. Product `a9fad3b`, Lab receipt `956017e`. [Visual proof](MAP.md#promises)

### Evidence map and inherited packaging

- **MAP35** [Internal Product and Lab evidence maps] Refreshes source coordinates and the Lab catalogue, and adds stale-coordinate contrasts. Relative to MAP33, the Product map decreased by 9 bytes to 29,985 bytes and increased by 106 o200k_base tokens to 7,927. The Lab map decreased by 25 bytes to 14,963 bytes and by 6 tokens to 4,144. The tool-map check recorded 16 MCP tools and zero drift, and the Lab projection suite passed 38/38 [CITED]. Matched before/after throughput is absent. Product `92f7943`, Lab receipt `6538eec`. [Product truth map](MAP.md)

**Inherited wheel packaging and compaction.** WHL1 synchronized the wheel inventory after planner retirement and restored offline source-wheel and bootstrap builds (Product `ecba49f`, Lab receipt `6363d63`). The historical receipt recorded 85 tracked paths with 38 wheel-source and 47 source-only [CITED]. This cut has 93 tracked paths with 38 wheel-source and 55 source-only [MEASURED]. The Product census at `6f7b390` recorded a decrease from 860,048 to about 766,000 o200k_base tokens [CITED]. A fresh census is absent.

**Known issue (#56).** The external report of inert clicks during 600 ms and 1,000 ms hover fades remains open [CITED]. An installed rerun is absent. P9R fixed PERF9's early hover release for multi-frame fades. On the historical X86C cut (`fc5b3d6`), paint starting roughly 325–450 ms after motion could still let an inert visual click report `SETTLED` [CITED]. AUDP9R shipped in v0.0.16 and is inherited in this cut. Its 380 ms delayed hover and 400 ms CSS contrasts returned `UNPROVED` [CITED] (Product `ad4330b`, Lab receipt `c1d0032`). [#56](https://github.com/oguirado/Standpoint/issues/56)

**Linux x86_64 assets.** The previous release publishes an x86_64 wheel, installer and checksums [CITED]. Hosted qualification for this cut is absent. [Previous release assets](https://github.com/oguirado/Standpoint/releases/tag/v0.0.35)

Historical releases (0.0.35 through 0.0.1) are archived in `CHANGELOG_HISTORY.md` in the Lab repository pinned by [`lab.lock`](lab.lock).
