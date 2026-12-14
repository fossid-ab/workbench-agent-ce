# Proposal

## Why

GitLab merge requests show findings from any tool that writes a Code Quality (CodeClimate) report to `artifacts:reports:codequality`. `gate-results-output` gives `evaluate-gates` an SCM-neutral model of what its gates found; this change renders it for GitLab and adds the `--annotate` option every later annotator uses. It reworks PR #53's GitLab component on top of that model.

## What Changes

- New opt-in `--annotate [auto|gitlab]`. A bare `--annotate` means `auto`, which runs the first registered annotator whose CI is detected. Without `--annotate`, nothing is annotated.
- With `--annotate` and no `--gate-result-save-path`, the gate results JSON is still written, to `fossid-gate-results.json`.
- New `--annotate-path PATH` sets the annotator's output file (GitLab default `fossid-code-quality.json`).
- The GitLab annotator writes one Code Quality entry per finding, with severity from the finding's blocking flag and risk.
- Annotation never changes the gate result or exit code: an undetected CI or an annotator error prints a warning and skips the annotator.

## Capabilities

### New Capabilities

- `scm-annotations`: CI detection and the GitLab annotator.

### Modified Capabilities

- `evaluate-gates-command`: the `--annotate` and `--annotate-path` options.

## Non-goals

- Other annotators (`github-annotations` and later changes) and diff scoping (`annotation-diff-mode`).
- Merge request notes or other GitLab API calls.

## Impact

- New: `services/annotators/gitlab.py` (from PR #53's `gitlab/code_quality.py`)
- Changed: `services/annotators/__init__.py` (registry entry), `cli/parser.py`, `cli/validators.py`, `handlers/evaluate_gates.py`
- Docs: a GitLab pipeline example
- Supersedes PR #53's `gitlab-code-quality` change
