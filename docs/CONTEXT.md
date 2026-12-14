# Choose what enters the AI's context

Start with [README](../README.md) for the public entry points, [AGENTS](../AGENTS.md) for development and evidence rules, and the [truth map](../MAP.md) for implementation coordinates, witnesses and gaps. Read [Why](WHY.md) for fit, [Agent installation](AGENT_INSTALL.md) to install and connect your own MCP client, or the [Runbook](RUNBOOK.md) for a live operation. Read [CHANGELOG](../CHANGELOG.md) when a revision difference matters.

From the matching truth-map row, open only the named function and relevant contract. Follow the edge to its authority or readback code when you need to verify an effect. Use the named test and the corresponding evidence register entry when lab access is available. Keep the private lab out of general context and consult only relevant cases. A source location, a static test and an installed witness answer different questions.

## Context budget

This product snapshot uses about 569k tokens, measured by summing over Git-tracked files with `o200k_base`. Each tracked file contributes to one row. Counts are rounded where shown in thousands.

| Layer | Tokens |
|---|---:|
| Entry layer | 12k |
| Rust | 319k, including 54k in inline `#[cfg(test)]` modules |
| Python outside `.github/` | 164k |
| `Cargo.lock` | 30k |
| JSON files in `contracts/` | 11k |
| `.github/` | 11k |
| `profiles/` | 6k |
| Other tracked files | 16k |

Within the entry layer, README costs 3.2k, AGENTS 0.4k, MAP 4.0k and these guides together 4.5k.

Use these figures to budget a targeted read from the matching revision. Keep locks, workflows and fixture collections out of a session walkthrough unless the question involves them.
