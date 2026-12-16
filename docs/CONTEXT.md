# Choose what enters the AI's context

Start with [README](../README.md) for entry points, [AGENTS](../AGENTS.md) for development, the [truth map](../MAP.md) for owners and evidence, and the [Runbook](RUNBOOK.md) for operations. The [installation guide](AGENT_INSTALL.md) works from Product alone. Read [Why](WHY.md) for fit and [CHANGELOG](../CHANGELOG.md) for revision differences.

For `standpoint_run`, read the wire schema and the map row for the component you are changing. Follow the active MCP registry for client calls. `standpoint_run` is unavailable over MCP. The Lab index locates fixture evidence and the Product `lab.lock` determines the Lab revision for exact-release qualification. [Internal run groundwork](../MAP.md#internal-run-groundwork)

## Context budget

Count each tracked UTF-8 blob separately with `tiktoken` `o200k_base` and sum by the first matching area below. Include locks and exclude this page. The snapshot is based on `08cd1e3438d67ceb6be16a4fb6b3210c96cdbbd1` [MEASURED]. Its SHA-256 is `b70c1fbaae7d7c1e080510094764a05d6dba7dca262f52ead899781df9d9b84c` [MEASURED], over the NUL-terminated records from `git ls-tree -r -z` with this page's record removed.

| Area | Files [MEASURED] | Tokens [MEASURED] |
|---|---:|---:|
| `README.md`, `AGENTS.md`, `MAP.md` and remaining `docs/` | 6 | 16,843 |
| `.github/` | 5 | 20,948 |
| `profiles/` | 1 | 148 |
| Rust (`*.rs`) | 25 | 474,856 |
| Python (`*.py`) | 27 | 213,412 |
| `Cargo.lock` | 1 | 11,580 |
| JSON in `contracts/` | 10 | 45,108 |
| Other tracked files, including `lab.lock` | 10 | 21,357 |
| **Total** | **85** | **804,252** |

Read the named function and relevant contract first. Follow its owner to the independent effect readback or use the pinned Lab case when qualification is the task.
