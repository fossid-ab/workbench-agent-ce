# Proposal

## Why

`evaluate-gates` is the step a CI pipeline runs to decide whether a change may merge, but what it finds is visible only in the job log. Reviewers work in the merge or pull request. Every SCM has a way to show findings there (GitLab Code Quality, GitHub annotations, Bitbucket Code Insights, Azure DevOps log issues, Gerrit robot comments), and each wants a different format.

PR #53 proposed a GitLab Code Quality report built into `evaluate-gates`. Its data model, top-match lookups and Workbench file links are platform-neutral; only the renderer is GitLab's. This change keeps those parts, generalizes the model to all four gates, and puts each SCM behind an annotator, starting with GitLab and GitHub.

## What Changes

- `evaluate-gates` builds one **gate results** model from what its four gates read: pending identifications and policy warnings (file-level), vulnerabilities and component approvals (component-level). Each finding carries a content-based **risk** and a **blocking** flag derived from the `--fail-on-*` options in effect.
- New `--gate-result-save-path PATH` writes that model as JSON, a debug artifact of what the annotators were given.
- New opt-in `--annotate [auto|gitlab|github]` renders the model for the SCM's review UI. A bare `--annotate` means `auto`, which detects the CI from its environment variables. Without `--annotate`, nothing is annotated.
  - `gitlab`: a Code Quality (CodeClimate) JSON file for `artifacts:reports:codequality`.
  - `github`: workflow-command annotations on the job log and a findings table in the step summary.
- With `--annotate` and no `--gate-result-save-path`, the JSON is still written, to `fossid-gate-results.json`.
- New `--annotate-path PATH` sets the annotator's output file where it writes one (GitLab: default `fossid-code-quality.json`).
- New `--annotation-mode {all,diff}` (default `all`). `diff` limits annotations to files changed in the merge or pull request, found with `git diff` against the base commit the CI names; findings outside the change collapse into one summary annotation. `--diff-base REF` overrides the detected base. Gates and the JSON stay scan-wide. When the change cannot be determined, annotation falls back to `all` with a warning.
- Annotation never changes the gate result or exit code. An undetected CI, a failed write, or an annotator error prints a warning and skips the annotator.
- `WorkbenchLinks.file(path)` opens one file in the Workbench audit view (from PR #53).

## Capabilities

### New Capabilities

- `gate-results-and-annotations`: the gate results model, risk and blocking rules, CI detection, and the GitLab and GitHub annotators.

### Modified Capabilities

- `evaluate-gates-command`: the `--gate-result-save-path`, `--annotate` and `--annotate-path` options, and when results are written.

## Non-goals

- Annotators for Bitbucket, Azure DevOps, Gerrit, Jenkins and others. The annotator interface is designed for them; they are later changes.
- A standalone command that annotates from a saved JSON file. Annotating inside `evaluate-gates` keeps the report as fresh as the gates.
- Snippet line ranges for partial matches (v1 anchors pending files at line 1; the model carries ranges for later).
- SARIF output.
- Line-level diff scoping (only changed lines) and a path prefix option for scans rooted below the repository root.
- Fetching git history the job does not have; pipelines set the clone depth (documented).
- Posting to SCM APIs (merge request notes, check runs). v1 annotators only write files and job output.
- Gate behavior, messages or exit codes changing when no new option is given.

## Impact

- New: `services/gate_results/` (model, builder, risk and blocking rules), `services/annotators/` (registry, CI detection, `gitlab`, `github`)
- Changed: `handlers/evaluate_gates.py` (gate results keep their items and read errors; results and annotation written after next steps), `cli/parser.py`, `cli/validators.py`, `api/services/links_service.py` (`WorkbenchLinks.file`)
- Docs: evaluate-gates usage, GitLab and GitHub pipeline examples, `openspec/README.md` module table
- Supersedes PR #53
