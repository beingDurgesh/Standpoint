# Choose what enters the AI's context

Start with [README](../README.md) for the public entry points, [AGENTS](../AGENTS.md) for development and evidence rules, and the [truth map](../MAP.md) for implementation coordinates, witnesses and gaps. Read [Why](WHY.md) for fit, [Agent installation](AGENT_INSTALL.md) to install and connect your own MCP client, or the [Runbook](RUNBOOK.md) for a live operation. Read [CHANGELOG](../CHANGELOG.md) when a revision difference matters.

From the matching truth-map row, open only the named function and relevant contract. Follow the edge to its authority or readback code when you need to verify an effect. Use the named test and the corresponding evidence register entry when lab access is available. Keep the private lab out of general context and consult only relevant cases. A source location, a static test and an installed witness answer different questions.

## Context budget

Enumerate the current checkout with `git ls-files -z`. Decode each tracked file as UTF-8, count it separately with `tiktoken.get_encoding("o200k_base").encode_ordinary`, and sum by area. The census excludes itself so its reported counts stay reproducible.

| Area | Files [MEASURED] | Tokens [MEASURED] |
|---|---:|---:|
| `README.md`, `AGENTS.md`, `MAP.md` and the other `docs/` guides | 6 | 19,303 |
| `.github/` | 5 | 30,531 |
| `profiles/` | 15 | 6,085 |
| Rust (`*.rs`) | 35 | 423,316 |
| Python (`*.py`) outside the directories above | 27 | 219,727 |
| `Cargo.lock` | 1 | 29,772 |
| JSON files in `contracts/` | 9 | 41,534 |
| Other tracked files | 11 | 17,662 |
| **Total** | **109** | **787,930** |

The entry layer includes README at 2,686 tokens [MEASURED], AGENTS at 481 [MEASURED], MAP at 6,928 [MEASURED] and the other guides at 9,208 [MEASURED].

Use these figures to budget a targeted read from the matching revision. Keep locks, workflows and fixture collections out of a session walkthrough unless the question involves them.
