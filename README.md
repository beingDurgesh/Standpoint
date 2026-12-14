# Standpoint

> If you are an AI agent asked to install Standpoint, read [AGENTS.md](AGENTS.md), then follow [docs/AGENT_INSTALL.md](docs/AGENT_INSTALL.md).

Standpoint lets your AI work with real Linux apps. It can open isolated browser and desktop program sessions, observe them, act, and check the effects. It can also connect to a provisioned VNC or SPICE console through a separate endpoint interface. [Why use Standpoint?](docs/WHY.md)

## Support

| Surface | Installed evidence | Test coverage and limits |
|---|---|---|
| Browser | Packaged Google Chrome opened with a fresh profile or a private clone. Installed fixture runs witnessed frame capture, field focus and typing, stale-frame refusal and profile cleanup. | Tests cover catalogue and cursor binding, profile selection and source checks. Chrome input depends on an eligible owned session and a current target. Generic browser launches can lack owned input. Signed-in account actions remain unwitnessed. |
| Programs | An owned gedit window opened on a private display. Installed runs witnessed text insertion through AT-SPI, rejected a stale frame and closed the session. | Tests cover program name resolution, edit postconditions and replay. Program click targets require a matching native frame grant. Installed Program click qualification remains open. Use the actions advertised by the observation. |
| VM | Installed guest action proof is pending. | The saved-console interface exposes status, guest observation, proposal and rejoin. Tests exercise binding and replay with a stub. A disconnected viewer fails with `viewer_not_ready`. The prepared VM registry and supervised lifecycle are in development. |

See the [truth map](MAP.md) for the corresponding implementation and evidence.

## Install on Linux

Give your agent the repository location and ask it to install and use Standpoint. The agent checks the host, builds from the selected revision, and installs into a private prefix using the [native installer](docs/AGENT_INSTALL.md#native-install) or the [locked offline wheel](docs/AGENT_INSTALL.md#locked-offline-wheel-install).

## Connect an MCP client

The agent registers the installed stdio command in its own MCP client and verifies it by typing and saving a scratch document in gedit. It can then open an owned browser session with a fresh profile. [Connection and first session](docs/AGENT_INSTALL.md#connect-your-mcp-client)

## Viewer origin for VM consoles

The saved-console path needs an already-running console and a compatible `remote-viewer` with a pinned `standpoint.viewer-origin/v1` record. The guest viewport bridge must be available to open the console. Set `VIEWER` and `ORIGIN` to their absolute paths, and `VIEWER_SHA256` and `ORIGIN_SHA256` to their trusted digests. Check that discovery reports `scope: "vm"`, `status: "candidate"`, and the matching origin and digest.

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

From the clean clone, run the installed browser and gedit cases with the same offline wheelhouse and matching interpreter. The runner needs permission to create private Bubblewrap namespaces. It uses a fresh browser profile, private displays and a loopback page.

```bash
cd "$R"
"$PYTHON" -IB .github/standpoint_smoke.py \
  --expect-rev "$(git rev-parse HEAD)" --wheelhouse "$WHEELHOUSE" --skip-vm
```

Review the JSON case statuses for installation, MCP discovery, browser and gedit effects, the stale-frame refusal and cleanup. The VM case is reported as skipped in this example. Run `python3 -IB .github/standpoint_smoke.py --help` for the optional VM inputs.

## Report a problem

Use the [bug report template](.github/ISSUE_TEMPLATE/bug_report.md) for ordinary failures and the [pull request template](.github/pull_request_template.md) for changes. Include the revision, install route, terminal status and redacted evidence. Report vulnerabilities through the private process in [SECURITY.md](SECURITY.md).

## License

Standpoint is licensed under `AGPL-3.0-only`. See [LICENSE](LICENSE). The locked Rust dependency metadata lists compatible permissive terms or a permissive choice, including the Unicode terms required by `unicode-ident`. NumPy uses BSD-3-Clause and Pillow uses permissive HPND or MIT-CMU terms depending on the release. Redistribution of dependency wheels also carries the bundled-library terms. Review the GCC Runtime Library Exception in the NumPy wheel and the FreeType license options in the Pillow wheel when redistributing those builds.
