# Choose what enters the AI's context

Start with [README](../README.md) for entry points, [AGENTS](../AGENTS.md) for development, the [truth map](../MAP.md) for owners and evidence, and the [Runbook](RUNBOOK.md) for operations. The [installation guide](AGENT_INSTALL.md) works from Product alone. Read [Why](WHY.md) for fit and [CHANGELOG](../CHANGELOG.md) for revision differences.

## Context budget

Count every staged UTF-8 blob separately with `tiktoken` `o200k_base` and sum by the first matching area below. Include locks and exclude this page. The source is based on parent `cbe62cc0ccecc90d9c373a68f936df7a41a24f89` [MEASURED]. The exclusion digest is SHA-256 `be70bab9ce75c568149d9019bd747fd3d4f62390c8d548bcde6067484fea6629` [MEASURED], over the NUL-terminated records from `git ls-tree -r -z` on the staged tree with this page's record removed.

| Area | Files [MEASURED] | Tokens [MEASURED] |
|---|---:|---:|
| `README.md`, `AGENTS.md`, `MAP.md` and remaining `docs/` | 6 | 15,813 |
| `.github/` | 5 | 20,623 |
| `profiles/` | 15 | 6,085 |
| Rust (`*.rs`) | 35 | 392,600 |
| Python (`*.py`) | 27 | 247,528 |
| `Cargo.lock` | 1 | 29,772 |
| JSON in `contracts/` | 10 | 44,553 |
| Other tracked files, including `lab.lock` | 11 | 24,368 |
| **Total** | **110** | **781,342** |

Read the named function and relevant contract first. Follow its owner to the independent effect readback or use the pinned Lab case when qualification is the task.
