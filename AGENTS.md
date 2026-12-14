# Working on Standpoint

If you are an AI agent asked to install and use Standpoint, follow [docs/AGENT_INSTALL.md](docs/AGENT_INSTALL.md) to install it, connect your MCP client and verify a saved document.

## Contributing

Start with [MAP.md](MAP.md). Trace the public entry point to the code that owns the effect. Keep the CLI and MCP on their shared Rust-backed control path. Declare the files you own before editing, and check `SOURCE_FILES` and `SOURCE_ONLY` in `install/linux/wheel_backend.py` when adding or moving a tracked file.

## Prove the effect

- Run the same case against the parent and record the failure that the candidate fixes. A changed environment or an unexecuted case supplies no comparison.
- Generate an input the implementation could not have seen in advance. Treat fixture strings, fixed screen coordinates and elapsed sleeps as setup details. Select the live target from a fresh observation and wait for an observable condition within a deadline.
- Run a refusal or no-op case and independently verify that the affected resource stayed unchanged. Record the observed dispatch count where the surface exposes it.
- Read the effect through a channel independent of the action reply, such as saved bytes, page state or guest state. Record the revision, commands, case IDs, terminal statuses and relevant digests.

Apply `GENERATION_WIRE_BOUND` before dispatch. In planner runs, use one action per fresh observation through `ComputerUse.step`. Fence further input when delivery remains uncertain. Preserve passive viewer focus and retain custody until teardown is independently proved.

## Own the session

Use private Xvfb displays, private homes and browser profiles, and owned scratch and install prefixes. Keep input off foreign windows and the operator's display. Never access or copy another user's browser profile, credentials, cookies or tokens. Use disposable profiles and authorized test data for clone tests.

## Verify the change

Run `cargo fmt --check`, `cargo clippy --locked --workspace -- -D warnings` and `cargo test --locked --workspace`. Require `smoke_packed_rgb_extent` to execute and pass in `cargo test --locked smoke`. Use the installed smoke procedure in [README.md](README.md#smoke-test) for the public entry points. Keep qualification fixtures and private oracle material in the lab. Obtain approval before pushing or tagging.
