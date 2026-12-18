# Working on Standpoint

Use the [standalone guide](docs/AGENT_INSTALL.md) to install Standpoint, connect an MCP client and verify a saved document.

## Contributing

Start with [MAP.md](MAP.md). Trace the public entry point to the code that owns the effect. Keep the CLI and MCP on their shared Rust-backed control path. Declare the files you own before editing, and check `SOURCE_FILES` and `SOURCE_ONLY` in `install/linux/wheel_backend.py` when adding or moving a tracked file.

Use live `tools/list` and `standpoint_capabilities` for client workflows. On dynamic MCP Profile D, use the available `result.run.request`, route budgets and `result.run.cdp_steps`. Check `result.run.serial_sessions` for prepared VM eligibility. Inspect the terminal, verified prefix and successor authority before sending more input. After an interrupted proposal, recover the original claim through `standpoint_wait_verify`. Lab's `LAB_MAP.md` locates fixture coverage. Lab's `docs/LOG.md` identifies release and post-pin receipts, and `lab.lock` selects the exact-release Lab revision. [Bounded runs over MCP](MAP.md#bounded-runs-over-mcp) · [Public route ownership](MAP.md#promises)

## Prove the effect

- Run the same case against the parent and record the failure that the candidate fixes. A changed environment or an unexecuted case supplies no comparison.
- Generate an input the implementation could not have seen in advance. Treat fixture strings, fixed screen coordinates and elapsed sleeps as setup details. Select the live target from a fresh observation and wait for an observable condition within a deadline.
- Run a refusal or no-op case and independently verify that the affected resource stayed unchanged. Record the observed dispatch count where the surface exposes it.
- Read the effect through a channel independent of the action reply, such as saved bytes, page state or guest state. Record the revision, commands, case IDs, terminal statuses and relevant digests.

Apply `GENERATION_WIRE_BOUND` before dispatch. Bind each proposal to its fresh observation and verify its effect before choosing the next input. Fence further input when delivery remains uncertain. Preserve passive viewer focus and retain custody until teardown is independently proved.

## Own the session

Use private Xvfb displays, private homes and browser profiles, and owned scratch and install prefixes. Keep input off foreign windows and the operator's display. Never access or copy another user's browser profile, credentials, cookies or tokens. Use disposable profiles and authorized test data for clone tests.

## Verify the change

Run `cargo fmt --check`, `cargo clippy --locked --workspace -- -D warnings` and `cargo test --locked --workspace`. Require `smoke_packed_rgb_extent` to execute and pass in `cargo test --locked smoke`. Check Product projections with `python3 -IB tools/tool_map.py --check`. From Lab, run `STANDPOINT_PRODUCT="$PRODUCT" python3 -IB -m unittest discover -s tests -p test_projection.py -k coordinates -k accepts_committed_projections` to check both maps and their stale-coordinate contrasts. Use the [installed smoke](README.md#smoke-test) for public entry points and the [release qualification procedure](docs/RUNBOOK.md#release-qualification) for issue evidence and the exact Lab pin. Keep private fixtures in Lab. Obtain approval before pushing or tagging.
