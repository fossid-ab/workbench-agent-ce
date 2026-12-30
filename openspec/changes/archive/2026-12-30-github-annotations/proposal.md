# Proposal

## Why

GitHub Actions turns workflow commands printed to the job log (`::error title=…::`) into annotations on the run, its commit and the pull request, with no token and on any workflow trigger. The `gate-results` spec gives `evaluate-gates` an SCM-neutral model of what its gates found; this change renders it for GitHub. GitHub is the first annotator to land, so this change also adds the `--annotate` and `--annotation-mode` options every annotator uses (planned in `gitlab-annotations` until now).

## What Changes

- New opt-in `--annotate [auto|github]`. A bare `--annotate` means `auto`, which runs the first registered annotator whose CI is detected; `auto` selects GitHub when `GITHUB_ACTIONS` is `true`. Without `--annotate`, nothing is annotated.
- New `--annotation-mode {summary,detailed}`, default `summary`: one annotation per gate, from the gates' own reads with no extra Workbench calls; or every finding with its file and lines, with top-match lookups. `annotation-diff-mode` adds `diff` as a third mode.
- `--annotate json` and `--annotate sarif` write the results to a file for other tools. A target writes only its own output. `--annotate json` replaces `--gate-result-save-path`.
- New `--annotation-file-path PATH` sets the output file of annotators that write one.
- The gate results gain a `gate` per finding and a `summary` and `links` per gate, so every annotator can show one annotation per gate the same way.
- The GitHub annotator prints one workflow command per gate with findings (an `error` when the gate fails the job, else a `warning`) and appends the gate results and every finding to the step summary. In `detailed` mode it also writes SARIF of every finding with a file, for code scanning.
- Annotation never changes the gate result or exit code: no CI detected or an annotator error prints a warning.

## Capabilities

### New Capabilities

- `scm-annotations`: annotation modes, CI detection and the GitHub annotator.

### Modified Capabilities

- `evaluate-gates-command`: the `--annotate`, `--annotation-file-path` and `--annotation-mode` options.
- `gate-results`: the finding's `gate`, and the gate's `summary` and `links`.

## Non-goals

- Other annotators (`gitlab-annotations` and later changes) and the `diff` mode (`annotation-diff-mode`).
- Uploading the SARIF (the workflow's `upload-sarif` step does) and check-run API calls.

## Impact

- New: `services/annotators/github.py`, `services/annotators/sarif.py`
- Changed: `services/annotators/base.py` (modes), `services/annotators/__init__.py` (registry entry), `services/gate_results/` (model, builder, schema, example), `cli/parser.py`, `cli/validators.py`, `handlers/evaluate_gates.py`
- Docs: GitHub Actions workflow examples for both modes
