# Choose what enters the AI's context

Start with [README](../README.md) for entry points, [AGENTS](../AGENTS.md) for development, the [truth map](../MAP.md) for owners and evidence, and the [Runbook](RUNBOOK.md) for operations. The [installation guide](AGENT_INSTALL.md) works from Product alone. Read [Why](WHY.md) for fit and [CHANGELOG](../CHANGELOG.md) for revision differences.

For `standpoint_run`, read the wire schema and the owning component's map row. The installed dynamic MCP registry and capabilities determine availability and route budgets. The Lab map and evidence index locate fixtures and historical receipts. Product `lab.lock` selects the Lab revision for exact-release qualification. [Bounded runs over MCP](../MAP.md#bounded-runs-over-mcp)

## Context budget

Count each tracked UTF-8 blob separately with `tiktoken` `o200k_base` and sum by the first matching area below. Include locks and exclude this page. The snapshot uses the source revision reviewed for this map, `8d7d9ad22be7022991b249f559e81ae1084eeeb0` [MEASURED]. Its SHA-256 is `8b88d80239a3cf6fc85dc46a14f0c2e01b9ead67bb2715c4aa7ff46b76228e93` [MEASURED], over the NUL-terminated records from `git ls-tree -r -z` with this page's record removed.

| Area | Files [MEASURED] | Tokens [MEASURED] |
|---|---:|---:|
| `README.md`, `AGENTS.md`, `MAP.md` and remaining `docs/` | 6 | 17,606 |
| `.github/` | 8 | 23,079 |
| `profiles/` | 1 | 148 |
| Rust (`*.rs`) | 27 | 582,901 |
| Python (`*.py`) | 27 | 235,244 |
| `Cargo.lock` | 1 | 11,580 |
| JSON in `contracts/` | 10 | 48,815 |
| Other tracked files, including `lab.lock` | 10 | 29,192 |
| **Total** | **90** | **948,565** |

Read the named function and relevant contract first. Follow its owner to the independent effect readback or use the pinned Lab case when qualification is the task.
