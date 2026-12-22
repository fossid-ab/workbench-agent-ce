# Design

## Layout

| Module | Holds |
|---|---|
| `services/gates/base.py` | `GateRun` (client, project, scan, options, checkout), `GateRead`, `GateOptions`, the failed-read helper, the thread helper |
| `services/gates/<gate>.py` | `read(run)`, `look_up(run, read)`, `summarize(read, links)`, `build_findings(read, details, options, links, source_root)` |
| `services/gates/common.py` | Wording the gates share |
| `services/gates/results.py` | `read_gates`, `look_up_details`, `build_summary`, `add_details`; `GATE_MODULES` |
| `services/gates/paths.py`, `snippets.py` | Placing findings in the checkout |
| `services/gate_results/` | The contract: `model`, `rules`, `text`, the schema and its reference |
| `services/annotators/console.py` | What every run prints, from `GateResults`: gate blocks, what fails the job, Next Steps |

This replaces the layout in `blocking-annotation-details` design §1.

## Rules, checked by `tests/unit/services/gates/test_boundaries.py`

- Every gate module has the four functions. Only `read` and `look_up` (and private helpers) take the client; `summarize` and `build_findings` take data only.
- No gate module imports another.
- `gate_results` imports nothing from the gates, the annotators, the handlers or the API.
- The console, like every annotator, imports only the gate results model.

## Decisions

- **A read never raises for Workbench errors.** `ApiError` and `NetworkError` become a failed read; anything else is a bug and stops the run, as before.
- **Parallel reads** use the daemon-thread helper the lookups already used, so an interrupt still stops the run at once. Reads print their own notes (approval requests, VEX suppressions, missing components) as they go.
- **Console findings without lookups:** pending files without their top match, policy as counts, vulnerabilities and approvals in full. They come from `add_details` without `details`.
- **Gate results are built on every run**, since the console prints from them. Building them makes no Workbench call. If they cannot be built, the console prints each gate's outcome and count, and nothing is annotated.
