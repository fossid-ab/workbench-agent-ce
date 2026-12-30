# Proposal

## Why

Gates cover the whole scan, so a merge or pull request fails on problems that were there before it. People then look past a failed gate, or stop using it. This change lets the gates fail only on what the target branch does not already have.

It replaces the `diff` annotation mode proposed before, which would have hidden old findings while the job still failed because of them.

## What Changes

- New `--baseline-scan NAME`: a scan in the same project, usually that of the target branch. A `--fail-on-*` option then fails the job only for problems that the baseline scan does not have.
- Known problems are counted in the summaries ("2 already in the baseline"), and have no findings.
- `--annotation-mode` keeps its two values and its meaning. The baseline decides what fails the job, and the mode how much is shown. It works without `--annotate` too.
- Without a usable baseline, the gates cover the whole scan, with a warning.

## Capabilities

### New Capabilities

- `gate-baseline`: the option, what makes a problem known for each gate, and the fallback.

### Modified Capabilities

- `evaluate-gates-command`: a baseline allows Workbench calls beyond the gates' own.
- `gate-results`: the `baseline` entry and the known count per gate.

## Non-goals

- Comparing with git: no diff of changed files, no base commit and no clone depth.
- Finding the target branch's scan from the CI environment. The pipeline names it.
- Creating or updating the baseline scan.
- Changing identifications. Reusing them stays with the scan commands.

## Impact

- New: `services/gates/baseline.py`
- Changed: `services/gates/`, `services/gate_results/`, `cli/`, `handlers/evaluate_gates.py`
- Docs: pipelines that scan the default branch, reuse its identifications, and name it as the baseline

## Status

Not to be built until section 1 of tasks.md is done.
