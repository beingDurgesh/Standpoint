# Standpoint

> If you are an AI agent asked to install Standpoint, read [AGENTS.md](AGENTS.md), then follow [docs/AGENT_INSTALL.md](docs/AGENT_INSTALL.md).

Standpoint provides MCP tools for isolated Linux application sessions. This pre-release documents the evidence for each supported workflow below. [Why use Standpoint?](docs/WHY.md)

The Python control layer manages session custody and exposes observation, proposal and verification tools. Rust binds input and proof to owned applications through CDP, AT-SPI, X11 or a provisioned guest console. Lab holds integration fixtures and qualification evidence. The internal `standpoint_run` groundwork is unavailable over MCP. [Architecture and evidence](MAP.md)

## Support

Version 0.0.18 has hosted Linux `x86_64` smoke and fixture coverage for the fresh owned Chrome software-rendering fallback on hosts without a usable GPU. Release fixtures cover more specific MCP lease refusals, launch-failure diagnostics, closed-session state reclamation and compact observation OCR. Compact observations with CDP or AT-SPI targets offer visual-mark OCR on request. Pure-vision compact observations label retained marks by default. Prebuilt Linux `x86_64` assets for 0.0.18 ship once the `release-x86_64` workflow passes. [Release notes](CHANGELOG.md#0018--2026-12-16)

| Surface | Evidence |
|---|---|
| Owned Chrome and Program | Installed checks exercised fresh Chrome field input, private clone cleanup and gedit insertion and save. Fixtures cover Chrome autocomplete, stable click geometry, tabs, dialogs, history and refusals, plus Program targets, audited Terminal and LibreOffice launchers, Calc, visual keys and trusted `/usr/games` discovery. Real-account input remains open. |
| MCP and session lifecycle | Installed discovery, explicit close and EOF cleanup. Fixtures cover capabilities, replay, raw/MCP parity, nested and opaque close contexts, short waits and rejoin, compact observations and OCR line boxes. Spanish audit OCR accuracy remains open. |
| Prepared and saved VM consoles | Fixtures cover graphical guests, saved VNC/SPICE binding and replay, QEMU serial poweroff and Firecracker admission. The external adapted QEMU route saw `INPUT_UNCERTAIN` on Ctrl+D. Installed native guest qualification remains open. |
| Release and install | Native bootstrap has installed plain-client gedit save and cleanup evidence. Linux `aarch64` uses signed release assets. Linux `x86_64` uses staged, attested assets after hosted smoke. A passing `0.0.6` hosted smoke was reported and its receipt is absent. Live end-to-end use with a real AI client remains open. |

The [truth map](MAP.md) links implementations to witnesses and limits. The tracker items below remain open. Audit #26 records partial coverage for #8, #11, #12 and #14 and failures for #9, #10 and #13. [External audit](https://github.com/oguirado/Standpoint/issues/26)

| Area | Open issues |
|---|---|
| MCP and custody | Repeated opens [#1](https://github.com/oguirado/Standpoint/issues/1), unproved delivery [#10](https://github.com/oguirado/Standpoint/issues/10), close arguments [#19](https://github.com/oguirado/Standpoint/issues/19), context expiry [#23](https://github.com/oguirado/Standpoint/issues/23), retained run directories [#24](https://github.com/oguirado/Standpoint/issues/24). |
| Observation and input | Clipboard and gestures [#7](https://github.com/oguirado/Standpoint/issues/7), visual marks [#8](https://github.com/oguirado/Standpoint/issues/8), OCR [#9](https://github.com/oguirado/Standpoint/issues/9), Program readiness [#11](https://github.com/oguirado/Standpoint/issues/11), first observation [#14](https://github.com/oguirado/Standpoint/issues/14), xcalc [#20](https://github.com/oguirado/Standpoint/issues/20), Program discovery [#25](https://github.com/oguirado/Standpoint/issues/25). |
| Chrome and VM | Fresh startup under load [#16](https://github.com/oguirado/Standpoint/issues/16), dialogs [#17](https://github.com/oguirado/Standpoint/issues/17), downloads and clone diagnostics [#18](https://github.com/oguirado/Standpoint/issues/18), native serial poweroff [#21](https://github.com/oguirado/Standpoint/issues/21). |
| Install and release | Public schema marker [#5](https://github.com/oguirado/Standpoint/issues/5), Rust test reliability [#12](https://github.com/oguirado/Standpoint/issues/12), bootstrap diagnostics [#13](https://github.com/oguirado/Standpoint/issues/13), corrupt install receipts [#22](https://github.com/oguirado/Standpoint/issues/22). |

## Install on Linux

Use the [standalone installation guide](docs/AGENT_INSTALL.md) for verified release assets, a clean offline source build or a locked wheel. Follow its [architecture-specific signature and pin checks](docs/AGENT_INSTALL.md#bootstrap-once).

## Connect an MCP client

Use the installed stdio command and private server environment. [Client setup and independent gedit save check](docs/AGENT_INSTALL.md#connect-your-mcp-client)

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
