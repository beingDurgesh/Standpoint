# Working on Standpoint

Use the [standalone guide](docs/AGENT_INSTALL.md) to install Standpoint, connect an MCP client and verify a saved document.

## Contributing

Start with [MAP.md](MAP.md). Trace the public entry point to the code that owns the effect. Keep the CLI and MCP on their shared Rust-backed control path. Declare the files you own before editing, and check `SOURCE_FILES` and `SOURCE_ONLY` in `install/linux/wheel_backend.py` when adding or moving a tracked file.

Use live `tools/list` and `standpoint_capabilities`. On dynamic MCP Profile D, read `result.run.request`, route budgets, `result.run.cdp_steps` and `result.run.serial_sessions`. Bind minimal proposals to the observation's opaque `context` and current action offers. Recover crowded-out marks through `standpoint_observe` and follow `next_cursor` within the live view. Check the terminal, verified prefix and successor authority before sending more input. Recover interrupted proposals through `standpoint_wait_verify` with `original_request_id`. Lab's `LAB_MAP.md` locates runners, fixtures and Rust tests supplied by `tests/rust-unit/overlays.json`. Lab's `docs/LOG.md` identifies the release receipt and the Lab revision pinned by `lab.lock`. [Bounded runs over MCP](MAP.md#bounded-runs-over-mcp) · [Public route ownership](MAP.md#promises)

## Prove the effect

- Run the same case against the parent and record the failure that the candidate fixes. A changed environment or an unexecuted case supplies no comparison.
- Generate an input the implementation could not have seen in advance. Treat fixture strings, fixed screen coordinates and elapsed sleeps as setup details. Select the live target from a fresh observation and wait for an observable condition within a deadline.
- Run a refusal or no-op case and independently verify that the affected resource stayed unchanged. Record the observed dispatch count where the surface exposes it.
- Read the effect through a channel independent of the action reply, such as saved bytes, page state or guest state. Record the revision, commands, case IDs, terminal statuses and relevant digests.

Apply `GENERATION_WIRE_BOUND` before dispatch. Bind each proposal to its fresh observation and verify its effect before choosing the next input. Fence further input when delivery remains uncertain. Preserve passive viewer focus and retain custody until teardown is independently proved.

## Own the session

Use private Xvfb displays, private homes and browser profiles, and owned scratch and install prefixes. Keep input off foreign windows and the operator's display. Never access or copy another user's browser profile, credentials, cookies or tokens. Use disposable profiles and authorized test data for clone tests.

## Verify the change

Run `cargo fmt --check`, `cargo clippy --locked --workspace -- -D warnings` and `cargo test --locked --workspace`. Require `smoke_packed_rgb_extent` to execute and pass in `cargo test --locked smoke`. Check Product projections with `python3 -IB tools/tool_map.py --check`. From Lab, run `PYTHONPATH="$PRODUCT" STANDPOINT_PRODUCT="$PRODUCT" python3 -B -m unittest discover -s tests -p test_projection.py -k coordinates -k accepts_committed_projections` to check both maps and their stale-coordinate contrasts. Use the [installed smoke](README.md#smoke-test) for public entry points and the [release qualification procedure](docs/RUNBOOK.md#release-qualification) for issue evidence and the exact Lab pin. Keep private fixtures in Lab. Obtain approval before pushing or tagging.

## Run Rust tests on a shared integration host

The CL1 abstract-socket test and the AUDTMP2 live bus rollback child reserve displays from the same pool. If another job fills it, both can report `no free private display` before reaching their assertions. Give the engine library tests their own network namespace for abstract sockets and a private `/tmp` for X sockets and lockfiles. Keep loopback available, start the tests in a process group visible inside the PID namespace and retain the invoking non-root UID for directory ownership checks.

Use a checkout, Cargo cache and target directory outside `/tmp`.

```bash
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
unshare --map-root-user --net --pid --fork --kill-child --mount-proc -- bash -ec '
  mount -t tmpfs -o mode=0755 tmpfs /tmp
  ip link set lo up
  exec unshare --map-user="$1" --map-group="$2" -- bash -ec '"'"'
    mkdir -m 1777 /tmp/.X11-unix
    mkdir -m 700 /tmp/home /tmp/runtime /tmp/t
    unset DISPLAY WAYLAND_DISPLAY XAUTHORITY DBUS_SESSION_BUS_ADDRESS
    unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME XDG_STATE_HOME
    export HOME=/tmp/home XDG_RUNTIME_DIR=/tmp/runtime TMPDIR=/tmp/t
    export CARGO_NET_OFFLINE=true
    exec setsid --fork --wait "$@"
  '"'"' bash "${@:3}"
' bash "$(id -u)" "$(id -g)" cargo test --locked -p standpoint-engine --lib
```

Run the remaining workspace targets on the host. The installer tests need the host ownership of the distro Python.

```bash
cargo test --locked --workspace --exclude standpoint-engine
cargo test --locked -p standpoint-engine --bins
cargo test --locked -p standpoint-engine --doc
```
