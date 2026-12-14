# Proposal

## Why

GitHub Actions turns workflow commands printed to the job log (`::error file=…,line=…::`) into annotations on the run and on the pull request's changed files, with no token. This change adds a GitHub annotator for the gate results model.

## What Changes

- `--annotate` accepts `github`; `auto` selects it when `GITHUB_ACTIONS` is `true`.
- The GitHub annotator prints one workflow command per finding, at most 10 per level, and appends a findings table to the step summary.

## Capabilities

### New Capabilities

- (none)

### Modified Capabilities

- `scm-annotations`: the GitHub annotator and its detection.
- `evaluate-gates-command`: the `github` annotate target.

## Non-goals

- SARIF output and check-run API calls.

## Impact

- New: `services/annotators/github.py`
- Changed: `services/annotators/__init__.py` (registry entry)
- Docs: a GitHub Actions workflow example
