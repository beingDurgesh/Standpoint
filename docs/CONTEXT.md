# Choose what enters the AI's context

Start with [README](../README.md) for entry points, [AGENTS](../AGENTS.md) for development, the [truth map](../MAP.md) for owners and evidence, and the [Runbook](RUNBOOK.md) for operations. The [installation guide](AGENT_INSTALL.md) works from Product alone. Read [Why](WHY.md) for fit and [CHANGELOG](../CHANGELOG.md) for revision differences.

## Context budget

Count every staged UTF-8 blob separately with `tiktoken` `o200k_base` and sum by the first matching area below. Include locks and exclude this page. The source is based on parent `d85390f2dfa99cb233e82d0363d049f3427e3b2a` [MEASURED]. The exclusion digest is SHA-256 `a21facbeea5b9593aa8add33dc008ab95d295a7010d8c36772a8268cf37e5a68` [MEASURED], over the NUL-terminated records from `git ls-tree -r -z` on the staged tree with this page's record removed.

| Area | Files [MEASURED] | Tokens [MEASURED] |
|---|---:|---:|
| `README.md`, `AGENTS.md`, `MAP.md` and remaining `docs/` | 6 | 15,027 |
| `.github/` | 5 | 33,339 |
| `profiles/` | 15 | 6,085 |
| Rust (`*.rs`) | 35 | 492,799 |
| Python (`*.py`) | 27 | 242,182 |
| `Cargo.lock` | 1 | 29,772 |
| JSON in `contracts/` | 9 | 44,134 |
| Other tracked files, including `lab.lock` | 11 | 21,645 |
| **Total** | **109** | **884,983** |

Read the named function and relevant contract first. Follow its owner to the independent effect readback or use the pinned Lab case when qualification is the task.
