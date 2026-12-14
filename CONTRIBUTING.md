# Contributing to Standpoint

Start from the [truth map](MAP.md). Identify the public operation and follow it
to the code that verifies the effect. Keep changes focused on that behavior.

## Build and test

Run these commands from the product checkout. See the [README](README.md) for
Linux installation and the [repository guidance](AGENTS.md) for lab setup.

```bash
cargo build --locked --workspace
cargo fmt --check
cargo clippy --locked --workspace -- -D warnings
cargo test --locked --workspace
cargo test --locked smoke
```

Confirm that the Rust smoke run reports `smoke_packed_rgb_extent` passing.
For installed runtime testing, use a private display and a private home or
browser profile. When the checkout includes the GitHub smoke harness, run
`python3 -IB .github/standpoint_smoke.py` from the checkout root and retain its
redacted JSON. The [bug report template](.github/ISSUE_TEMPLATE/bug_report.md)
also accepts a redacted MCP request and its response.

## Show the effect

- For an issue, give the exact commit, OS, architecture, desktop session,
  install route, reproduction, and expected versus observed behavior. Include
  independent readback and a working contrast on the same machine or the last
  good revision. Name the affected promise or transition in [MAP.md](MAP.md)
  when known.
- For a pull request, show the same case failing on the parent and passing
  after the change. Include both commands and their relevant outputs, list
  the files touched, and identify the affected [MAP.md](MAP.md) row.
- Prove the effect through independent readback, such as reopening saved
  output or observing the resulting session state. A fixture string, fixed
  coordinate, or artificial sleep cannot serve as proof.
- Supply redacted excerpts. Keep raw logs with private data, private-account
  screenshots, cookies, tokens, credentials, and home paths out of reports.

## Submit the change

Use focused commits with short, imperative subjects that name the behavior
changed. Leave unrelated refactors out of the pull request.

Reports and pull requests from bots are welcome. Their results are evidence
until a maintainer reproduces them. Bot submissions require maintainer review
and are never auto-merged.

By submitting a contribution, you license it under AGPL-3.0-only, the same
license under which Standpoint distributes it. See [LICENSE](LICENSE).
