# Tasks

- [x] 1. Move the gate modules, builder, paths and snippets to `services/gates/`; split `lookups` into `pending`, `policy` and `base`
- [x] 2. Move each gate's read from the handler into its module, with `GateRun` and `GateOptions.from_params`
- [x] 3. `read_gates` reads at once; `look_up_details` and `add_details` take details by gate
- [x] 4. `annotators/console.py` prints every gate's entry and what fails the job; the handler only runs the steps
- [x] 5. Tests: reads per gate, parallel reads, boundaries, console, handler end to end
- [x] 6. Spec delta for the command's console output
- [x] 7. Live run on a scan with findings in every gate: the detailed JSON matches the old code
