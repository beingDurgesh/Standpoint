## Behavior changed

Describe the affected promise or transition and name its [MAP.md](../MAP.md)
row. Explain any change to the row or its evidence.

## Before and after

- Parent commit, failing case, exact command, and relevant redacted output:
- Candidate commit, same case and command, and relevant passing output:
- Independent readback of the effect:

## Scope and proof

- Files touched and why:
- [ ] This change contains no unrelated refactors.
- [ ] The proof uses independent readback and does not rely on a fixture string,
  fixed coordinate, or artificial sleep.

## Map rows

- Changed paths matched to MAP.md rows, and unmapped paths:
- Each affected claim updated or explicitly revalidated (owner symbol,
  contract, refusal, independent case, qualification scope):
- `python3 -IB tools/tool_map.py --check` and Lab `tests/test_projection.py`:

## Token report

Count each tracked Git blob with `o200k_base`, including locks, docs and
`docs/CONTEXT.md`. Mark any missing measurement unknown. No offsetting cut is
required.

- Product parent and candidate pins:
- Lab parent and candidate pins:

| Repo | Additions | Removals | Transfers | Net |
|---|---:|---:|---:|---:|
| Product | | | | |
| Lab | | | | |
| Combined | | | | |

| Split | Product | Lab |
|---|---:|---:|
| Map (`MAP.md`, `LAB_MAP.md`) | | |
| Generated (projections, schemas) | | |
| Test | | |
| One-time (migration, receipt) | | |

- Wheel bytes and text, when packaging changes:
- Real session input (instructions, Lab and tool output) versus estimated read
  sets:
- Growth explained by capability or proof, with its owning promise:
