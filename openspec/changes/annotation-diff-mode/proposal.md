# Proposal

## Why

On a merge or pull request, annotations on files the change never touched are noise, and on GitHub they can use up the per-step annotation limit before the relevant ones show. This change lets annotators show only findings in the files the change touches, while gates stay scan-wide.

## What Changes

- `diff`, a third value of `--annotation-mode`, beside `summary` (the default) and `detailed`. `diff` shows the gate summaries plus inline annotations for findings that fail the job in files changed in the merge or pull request, found with `git diff` against the base commit the CI names. Top matches are looked up for the changed pending files only.
- New `--diff-base REF` overrides the detected base.
- The gate results record the change and whether each finding is in it. Gates stay scan-wide, and the JSON holds the findings that `detailed` does.
- When the change cannot be determined, annotation falls back to `summary` with a warning.

## Capabilities

### New Capabilities

- `scm-annotation-diff`: the `diff` mode and `--diff-base`, change detection, scoped annotations, fallback and path-alignment warning.

### Modified Capabilities

- `scm-annotation-github`: the change base in GitHub Actions, and the step summary in `diff` mode.
- `scm-annotation-gitlab`: the change base in GitLab CI.
- `gate-results`: the `change` entry and `in_change` per finding.

## Non-goals

- Line-level scoping (only changed lines) and a path prefix option for scans rooted below the repository root.
- Fetching git history the job does not have; pipelines set the clone depth (documented).

## Impact

- New: `services/annotators/change.py` (git diff helper, shared `select()`)
- Changed: `services/annotators/gitlab.py`, `services/annotators/github.py` (`change_base`), `services/gate_results/model.py`, `cli/parser.py`, `cli/validators.py`, `handlers/evaluate_gates.py`
- Docs: `fetch-depth: 2` and `GIT_DEPTH` in the pipeline examples
