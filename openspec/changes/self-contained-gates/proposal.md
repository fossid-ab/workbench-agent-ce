# Proposal

## Why

`evaluate-gates` read each gate in the handler, looked up the details of two gates in a separate `lookups` module, and worded every gate in `gate_results/gates`. A change to one gate touched three places, and the handler (865 lines) printed its own words for what the gates found, beside those of the annotations. The gates were read one after another, though none depends on another.

## What Changes

- **One module per gate** in `services/gates/`: `pending`, `policy`, `vulnerabilities`, `approvals`. Each reads its gate, looks up what its findings need, and words what it found, with the same four functions.
- **The handler only runs the gates**: it finds the scan, waits for it, reads the gates, puts the results together, prints them and hands them to the annotator. It drops to 211 lines, from 865.
- **The gates are read at once.** Their order in the output does not change.
- **One set of words:** the console prints each gate's summary from the gate results, the same words the annotations use. What fails the job follows, built from the gates' reads, so it costs no Workbench call; with `--annotation-mode detailed` it has the details too.
- **One place for next steps:** after the gates, one Next Steps section lists each Workbench page to act on, once: those of failing gates and what fails them, or, when nothing fails, of gates that found something to do.
- `gate_results` keeps only what the command writes: the model, rules, text and schema.

The console output changes. It is in no release yet in this form: annotations and the gate results are new since the last release.

## Capabilities

### Modified Capabilities

- `evaluate-gates-command`: the console summary, the policy count, approvals output, and gate results built on every run.

## Impact

- Moved: `services/gate_results/{builder,inputs,lookups,paths,snippets}.py` and `gate_results/gates/` to `services/gates/`.
- New: `services/annotators/console.py`.
- Changed: `handlers/evaluate_gates.py`.
- Unchanged: the gate results JSON, the annotators' output, the options and exit codes.
