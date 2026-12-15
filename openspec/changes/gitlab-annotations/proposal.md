# Proposal

## Why

GitLab merge requests show findings from any tool that writes a Code Quality (CodeClimate) report to `artifacts:reports:codequality`. The `gate-results` spec gives `evaluate-gates` an SCM-neutral model of what its gates found; this change renders it for GitLab, on the `--annotate` and `--annotation-mode` options and gate notes that `github-annotations` added. It reworks PR #53's GitLab component on top of that model.

## What Changes

- `--annotate` accepts `gitlab`; `auto` selects it when `GITLAB_CI` is `true`.
- The GitLab annotator writes a Code Quality report to `--annotation-file-path` (default `fossid-code-quality.json`) in both `--annotation-mode`s: `summary` (default, PR #53's fast report) has one entry per gate note, `detailed` one per finding. Severity comes from the blocking flag and risk.

## Capabilities

### New Capabilities

- (none)

### Modified Capabilities

- `scm-annotations`: the GitLab annotator and its detection.
- `evaluate-gates-command`: the `gitlab` annotate target.

## Non-goals

- Other annotators (`github-annotations` and later changes) and diff scoping (`annotation-diff-mode`).
- Merge request notes or other GitLab API calls.

## Impact

- New: `services/annotators/gitlab.py` (from PR #53's `gitlab/code_quality.py`)
- Changed: `services/annotators/__init__.py` (registry entry)
- Docs: a GitLab pipeline example
- Supersedes PR #53's `gitlab-code-quality` change
