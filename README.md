# Standpoint

> If you are an AI agent asked to install Standpoint, read [AGENTS.md](AGENTS.md), then follow [docs/AGENT_INSTALL.md](docs/AGENT_INSTALL.md).

Standpoint provides MCP tools for isolated Linux application sessions. This pre-release documents the evidence for each supported workflow below. [Propose and verify over MCP](docs/RUNBOOK.md#browser-and-program-sessions) · [Why use Standpoint?](docs/WHY.md)

Python owns session custody, MCP recovery and observations, including live-frame paging for compact Browser and Program views. Rust binds input to CDP, AT-SPI, X11 or a provisioned guest console and checks effects, including prompt canvas paint tied to Browser pointer delivery. Program capture can refresh retained accessibility samples before joining pixels and semantic targets. Program observations report bounded accessibility coverage in `ax_coverage` when available. Owned Browser close can report a witnessed `window_notify` phase. Profile D uses opaque observation contexts, offers private clipboard actions on eligible receivers and negotiates `standpoint_run` with `result.run` for routes, proofs and budgets. Clients can rejoin the verified prefix after a lost reply. Owned sessions support private viewer handback, operator-linked selections have an Up/Down proposal path, and saved graphical endpoints can pin their viewer runtime. [Architecture and evidence](MAP.md) · [Bounded run operations](docs/RUNBOOK.md#run-a-bounded-plan) · [Existing selection handoff](docs/RUNBOOK.md#hand-over-an-existing-selection)

## Support

Version 0.0.41 adds owned Browser downloads, held keys and pointer motion, and clearer feedback when a Program click changes the window. Full installed exact-pair qualification is pending. [Release notes](CHANGELOG.md#0041--2026-12-23)

| Surface | Evidence |
|---|---|
| Owned Chrome and Program | Installed checks exercised fresh Chrome field input, private clone cleanup and gedit insertion and save. Fixtures cover Chrome autocomplete, stable click geometry, tabs, dialogs, history and refusals, plus Program targets, audited Terminal and LibreOffice launchers, Calc, visual keys and trusted `/usr/games` discovery. Real-account input remains open. |
| MCP and session lifecycle | Installed discovery, explicit close and EOF cleanup. Fixtures cover capabilities, replay, raw/MCP parity, nested and opaque close contexts, short waits and rejoin, compact observations and OCR line boxes. Spanish audit OCR accuracy remains open. |
| Prepared and saved VM consoles | Fixtures cover graphical guests, saved VNC/SPICE binding and replay, QEMU serial poweroff and Firecracker admission. The external adapted QEMU route saw `INPUT_UNCERTAIN` on Ctrl+D. Installed native guest qualification remains open. |
| Release and install | Native bootstrap has installed plain-client gedit save and cleanup evidence. Linux `aarch64` uses signed release assets. Linux `x86_64` follows the hosted release qualification workflow. A passing `0.0.6` hosted smoke was reported and its receipt is absent. Live end-to-end use with a real AI client remains open. The abi3 release manifest pins NumPy and Pillow for CPython 3.12, 3.13 and 3.14 on both architectures. [Release qualification](docs/RUNBOOK.md#release-qualification) · [Measured install coverage](docs/AGENT_INSTALL.md#supported-cpython) |

The truth map links implementations to witnesses and limits. See the live tracker for current open issues. [Truth map](MAP.md) · [Open issues](https://github.com/oguirado/Standpoint/issues?q=is%3Aissue+is%3Aopen)

External audit #26 recorded partial coverage for #8, #11, #12 and #14 and failures for #9, #10 and #13. [External audit](https://github.com/oguirado/Standpoint/issues/26)

## Install on Linux

Use the [standalone installation guide](docs/AGENT_INSTALL.md) for verified release assets, a clean offline source build or a locked wheel. Follow its [architecture-specific signature and pin checks](docs/AGENT_INSTALL.md#bootstrap-once).

## Connect an MCP client

Use the installed stdio command and private server environment. [Client setup and independent gedit save check](docs/AGENT_INSTALL.md#connect-your-mcp-client)

## Watch a session and take control

Run `standpoint view` on your desktop to see your live sessions and open one in a window. Its button gives you the mouse and keyboard, and gives them back to the AI. `standpoint mcp --viewer desktop` opens a window for each new session. [Windows, control and limits](docs/RUNBOOK.md#watch-a-session-and-take-control)

## Viewer origin for VM consoles

The saved-console path has fixture/test evidence. To exercise it, use an already-running console, the guest viewport bridge and a compatible `remote-viewer` with a pinned `standpoint.viewer-origin/v1` record. Set `VIEWER` and `ORIGIN` to their absolute paths, and `VIEWER_SHA256` and `ORIGIN_SHA256` to their trusted digests. Check that discovery reports `scope: "vm"`, `status: "candidate"`, and the matching origin and digest.

```bash
"$HOST_BIN" --discover-viewer --viewer "$VIEWER" --viewer-sha256 "$VIEWER_SHA256" \
  --viewer-origin "$ORIGIN" --viewer-origin-sha256 "$ORIGIN_SHA256"
```

Start the resident on an owned private X11 seat. Set `SEAT` to the display, `AUTH` to its Xauthority file, `BUS` to the session bus socket path, `WORK` to an absolute owner-only directory and `SOCKET` to a short absolute socket path inside it.

```bash
"$HOST_BIN" --work-dir "$WORK" --socket "$SOCKET" \
  --viewer "$VIEWER" --viewer-sha256 "$VIEWER_SHA256" \
  --viewer-origin "$ORIGIN" --viewer-origin-sha256 "$ORIGIN_SHA256" \
  --viewer-display "$SEAT" --viewer-xauthority "$AUTH" --viewer-bus "$BUS"
```

After `ready: true`, use a second terminal with the same variables. Set `LABEL` and a console `URI` of the form `vnc://HOST:PORT` or `spice://HOST:PORT`. Retain the create key if you need to retry that same Add. Use the selected record's returned handle and revision for `HANDLE` and `REV`.

```bash
CREATE_KEY=$("$PYTHON" -IB -c 'import secrets; print(secrets.token_hex(24))')
"${SP[@]}" host --socket "$SOCKET" endpoint-add "$LABEL" "$URI" --key "$CREATE_KEY"
"${SP[@]}" host --socket "$SOCKET" endpoint-list
"${SP[@]}" host --socket "$SOCKET" endpoint-open "$HANDLE" "$REV"
"${SP[@]}" host --socket "$SOCKET" endpoint-mcp "$HANDLE" "$REV"
```

In that MCP server, call `endpoint_status` and `endpoint_observe` to get the live binding and guest raster. Use the same live binding with `endpoint_rejoin` after a lost proposal reply. Stop input if delivery remains uncertain and verify the guest state independently.

## Teardown

Close owned application sessions and verify removal before uninstalling. [Session close and EOF](docs/RUNBOOK.md#browser-and-program-sessions)

For a VM console, close MCP stdin, detach the viewer and verify that the saved record has `live: null`. Check guest liveness independently. The record remains available for another open.

```bash
"${SP[@]}" host --socket "$SOCKET" endpoint-detach "$HANDLE" "$REV"
"${SP[@]}" host --socket "$SOCKET" endpoint-status "$HANDLE" "$REV"
```

After closing native-install sessions, run `"$INSTALLER" uninstall --prefix "$PREFIX"` to remove owned generations. For a wheel install, discard the private install directory after all its sessions have closed.

## Configuration

- `STANDPOINT_DISPLAY_RANGE` selects an inclusive range for private Browser and Program displays. Use two decimal numbers separated by a hyphen, such as `140-159`, within `1` through `32767`. The default is `121-32767`. An invalid or exhausted range causes launch to fail.
- `standpoint run` returns `RUN_RETIRED` for historical configured task execution. Use `standpoint mcp` to discover programs and control sessions. The existing native attachment route uses `run --task-file` with a provisioned resident.

## Smoke test

Run the installed parity and task cases from a clean clone with the offline wheelhouse and a matching interpreter. The runner needs private Bubblewrap namespaces, Python's `jsonschema`, Tk for the X11 canvas and Tesseract with English data for OCR. It uses private displays, disposable browser profiles and a loopback page.

```bash
cd "$R"
"$PYTHON" -IB .github/standpoint_smoke.py \
  --expect-rev "$(git rev-parse HEAD)" --wheelhouse "$WHEELHOUSE" --skip-vm
```

Review the JSON case statuses for ordered MCP contracts, raw and MCP refusals, native gesture coverage, independent task readbacks and teardown. Each vision metric records its hits and sample count. A null count means the measurement is unavailable. The VM cases are skipped in this example. The runner's help lists the approved guest, viewer and optional viewer runtime inputs for the prepared and endpoint cases. The smoke scans retained run artifacts and release assets for credentials and profile stores.

## Report a problem

Use the [bug report template](.github/ISSUE_TEMPLATE/bug_report.md) for ordinary failures and the [pull request template](.github/pull_request_template.md) for changes. Include the revision, install route, terminal status and redacted evidence. Report vulnerabilities through the private process in [SECURITY.md](SECURITY.md).

## License

Standpoint is licensed under `AGPL-3.0-only`. See [LICENSE](LICENSE). The locked Rust dependency metadata lists compatible permissive terms or a permissive choice, including the Unicode terms required by `unicode-ident`. NumPy uses BSD-3-Clause and Pillow uses permissive HPND or MIT-CMU terms depending on the release. Redistribution of dependency wheels also carries the bundled-library terms. Review the GCC Runtime Library Exception in the NumPy wheel and the FreeType license options in the Pillow wheel when redistributing those builds.
