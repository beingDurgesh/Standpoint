# Standpoint

> If you are an AI agent asked to install Standpoint, read [AGENTS.md](AGENTS.md), then follow [docs/AGENT_INSTALL.md](docs/AGENT_INSTALL.md).

Standpoint provides MCP tools for isolated Linux application sessions. This pre-release documents the evidence for each supported workflow below. [Why use Standpoint?](docs/WHY.md)

## Support

**Live** means a real AI client completed the workflow. **Installed** means a plain client verified it on an installed build. **Fixture/test** covers controlled tests, including tests with real applications on disposable displays. **Static** covers source inspection. **Planned** marks qualification still to come. Installed results cover the builds exercised in those runs.

| Surface | Evidence level | Scope |
|---|---|---|
| Browser core | Installed | An external x86_64 audit of the first public release covered the browser core. Installed Google Chrome runs with disposable profiles exercised opening, frame capture, field focus and typing, stale-frame refusal and cleanup. |
| Browser discovery and private clones | Installed / Fixture/test | Installed clone runs used generated Chrome profiles and verified copy and removal. Tests cover typed candidate rejections, catalogue and cursor binding, profile selection, consent, clone cleanup and a disposable keyring route. Input requires an owned receiver and a current target. Generic launches can lack owned input. |
| Owned Chrome tabs | Fixture/test | Tests cover tab inventory, open, switch and close, tab ownership and stale context. |
| Signed-in browser account actions | Planned | Qualification on a real account remains open. |
| Browser and Program session lifecycle | Installed / Fixture/test | Installed runs witnessed explicit close and EOF cleanup. The lab exercised 30 Browser and gedit cycles with explicit closes in one MCP server. It checked observation claim and display release, structured `HOLD` replies and post-close proposal verification. Fixture tests cover recovery after delivered but unproved input when native authority is retained. |
| Program core | Installed | The external x86_64 audit also covered gedit. Installed runs witnessed text insertion through AT-SPI on a private display, stale-frame refusal and close. |
| Program discovery and semantic input | Fixture/test | Tests cover name resolution, first-observation AT-SPI readiness, bound click targets, edit postconditions and replay. Native regression tests cover insertion proof across horizontal editor scrolling. A repeated public MCP insertion run across editor scrolling remains open. Use the actions advertised by the observation. |
| Audited GNOME Terminal and LibreOffice launchers | Fixture/test | Tests resolve `gnome-terminal`, `libreoffice` and `soffice` and refuse altered launcher chains. Private application tests cover visible readback and MCP lifecycle for GNOME Terminal on an isolated bus and LibreOffice Writer via `soffice`. |
| MCP discovery and capabilities | Installed / Fixture/test | Installed tool discovery advertised the registry. Source transport tests cover the compact default capabilities reply, full map opt-in and schema validation for current and legacy arguments. |
| MCP facade and visual input | Installed / Fixture/test | Installed checks exercised Chrome field input and gedit save readback. Controlled tests cover browser canvas grounding, point clicks, visible typing and keys, scroll, drag, double-click, right-click, private clipboard copy and paste, Unicode text, region proof and structured error details on task-free replies. |
| Compact observations, visual marks and OCR | Fixture/test | Tests cover actionable target recall, compact calculator token budgets, overlap deduplication, mark labels, installed OCR languages and typed engine unavailability. Raster click fixtures distinguish canvas paint from cursor motion. |
| Prepared VMs through MCP | Fixture/test | Tests cover discovery, custody, viewer startup, guest proposals and teardown with controlled guest and console fixtures. |
| Headless prepared VM serial channel | Fixture/test | Protocol fixtures exercise the MCP text channel for compatible `qemu-system-aarch64` and Firecracker registrations. Bring your own hypervisor, guest kernel and compatible initramfs. Firecracker requires KVM. Installed serial qualification remains open. |
| Saved VNC or SPICE console | Fixture/test | The endpoint interface covers status, observation, proposal and rejoin against a provisioned console. Binding and replay tests use a stub viewer. A disconnected viewer returns `viewer_not_ready`. |
| Installed VM guest input | Planned | The smoke has conditional guest cases that require approved assets. Installed guest input qualification remains open. |
| Native bootstrap | Installed | Lab acceptance used a plain client to verify the MCP revision, tool discovery, gedit save and cleanup from a private install. |
| Offline smoke preflight and diagnostics | Fixture/test / Static | Tests cover early Bubblewrap failures and log retention. The GitHub workflow includes hosted-runner user namespace setup and redacted diagnostics artifact upload. Full installed smoke qualification remains open for this release. |
| End-to-end use with a real AI client | Planned | Live end-to-end qualification with a real AI client remains open. |

The truth map describes implementation paths and records the source revisions and limits of its evidence. [Truth map](MAP.md)

Open items include Browser cycles without an explicit close (#1), #7 and #13. Packaged Chrome discovery on `x86_64` remains under investigation.

The lockfile pins `serde_json` 1.0.157 and `serde` 1.0.228, incorporating the updates for RUSTSEC-2026-0649 and RUSTSEC-2026-0650. Task-free control replies include a stage, reason and next action for `HOLD` and other non-success codes. [Release notes](CHANGELOG.md#004--2026-12-14)

## Install on Linux

Prebuilt release assets are available for Linux `aarch64` only. On Linux `x86_64`, use the source bootstrap from a clean Git checkout. [Bootstrap from source](docs/AGENT_INSTALL.md#bootstrap-once)

The installation guide covers host checks, building a selected revision and using a private prefix. Installed evidence for native bootstrap is listed above. [Native install](docs/AGENT_INSTALL.md#native-install) · [Locked offline wheel](docs/AGENT_INSTALL.md#locked-offline-wheel-install)

## Connect an MCP client

Register the installed stdio command in your MCP client. The guide walks through the gedit save and fresh Chrome sessions covered by installed plain-client checks. [Connection and first session](docs/AGENT_INSTALL.md#connect-your-mcp-client)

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

For Browser and Program sessions, call `standpoint_session_close` with the latest context and require `CLOSED`. Closing the MCP input stream also requests cleanup of sessions owned by that server. Treat `CLEANUP_UNPROVED` or an unsuccessful shutdown as unresolved and check the owned processes, display and profile before reusing them.

For a VM console, close MCP stdin, detach the viewer and verify that the saved record has `live: null`. Check guest liveness independently. The record remains available for another open.

```bash
"${SP[@]}" host --socket "$SOCKET" endpoint-detach "$HANDLE" "$REV"
"${SP[@]}" host --socket "$SOCKET" endpoint-status "$HANDLE" "$REV"
```

After closing native-install sessions, run `"$INSTALLER" uninstall --prefix "$PREFIX"` to remove owned generations. For a wheel install, discard the private install directory after all its sessions have closed.

## Configuration

- `STANDPOINT_DISPLAY_RANGE` selects an inclusive range for private Browser and Program displays. Use two decimal numbers separated by a hyphen, such as `140-159`, within `1` through `32767`. The default is `121-32767`. An invalid or exhausted range causes launch to fail.
- The optional command planner reads `standpoint/config.json` under `XDG_CONFIG_HOME` (default `~/.config`), or takes `--config "$CONFIG"` before the command. Select an enabled adapter with `run --brain ADAPTER`. See the [planner configuration schema](contracts/planner-adapter-v1.schema.json).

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
