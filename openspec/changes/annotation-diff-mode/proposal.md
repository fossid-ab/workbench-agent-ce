# Proposal

## Why

On a merge or pull request, annotations on files the change never touched are noise, and on GitHub they can use up the per-step annotation limit before the relevant ones show. This change lets annotators show only findings in the files the change touches, while gates stay scan-wide.

## What Changes

- New `--annotation-mode {all,diff}` (default `all`). `diff` limits annotations to files changed in the merge or pull request, found with `git diff` against the base commit the CI names; findings outside the change collapse into one summary annotation.
- New `--diff-base REF` overrides the detected base.
- The gate results record the change and whether each finding is in it. Gates and the JSON's findings stay scan-wide.
- When the change cannot be determined, annotation falls back to `all` with a warning.

## Capabilities

### New Capabilities

- (none)

### Modified Capabilities

- `scm-annotations`: change detection per CI, diff-scoped annotations, fallback and path-alignment warning.
- `gate-results`: the `change` entry and `in_change` per finding.
- `evaluate-gates-command`: the `--annotation-mode` and `--diff-base` options.

## Non-goals

- Line-level scoping (only changed lines) and a path prefix option for scans rooted below the repository root.
- Fetching git history the job does not have; pipelines set the clone depth (documented).

## Impact

- New: `services/annotators/change.py` (git diff helper, shared `select()`)
- Changed: `services/annotators/gitlab.py`, `services/annotators/github.py` (`change_base`), `services/gate_results/model.py`, `cli/parser.py`, `cli/validators.py`, `handlers/evaluate_gates.py`
- Docs: `fetch-depth: 2` and `GIT_DEPTH` in the pipeline examples
