# Proposal

## Why

`evaluate-gates` is the step a CI pipeline runs to decide whether a change may merge, but what it finds is visible only in the job log. Reviewers work in the merge or pull request, and every SCM has its own way to show findings there (GitLab Code Quality, GitHub annotations, Bitbucket Code Insights, Azure DevOps log issues, Gerrit robot comments).

PR #53 proposed a GitLab Code Quality report built into `evaluate-gates`. Its data model, top-match lookups and Workbench file links are platform-neutral; only the renderer is GitLab's. This change builds the neutral part for all four gates: one gate results model and a JSON output of it. SCM annotators are later changes that render the same model (`gitlab-annotations`, `github-annotations`, `annotation-diff-mode`).

## What Changes

- `evaluate-gates` can build one **gate results** model from what its four gates read: pending identifications and policy warnings, vulnerabilities and component approvals. Each finding carries a content-based **risk** and a **blocking** flag derived from the `--fail-on-*` options in effect.
- New `--gate-result-save-path PATH` writes that model as JSON after the summary, whether the gates pass or fail.
- A pending file whose top match is a snippet is located at the lines it covers, from the match's highlight blocks (read against the checked-out file) or, failing that, Workbench's matched lines for the scanned file.
- A gate whose read fails is recorded as failed and reported as a `check_error` finding, so the output never looks like a clean scan it could not read.
- An annotator interface and registry (`services/annotators/`) that later changes plug SCMs into. No annotator and no `--annotate` option yet.
- `WorkbenchLinks.file(path)` opens one file in the Workbench audit view (from PR #53).
- Writing the JSON never changes the gate result or exit code; a write error prints a warning.

## Capabilities

### New Capabilities

- `gate-results`: the gate results model, findings per gate, risk and blocking rules, fingerprints, top-match lookups and links.

### Modified Capabilities

- `evaluate-gates-command`: the `--gate-result-save-path` option and when results are written.

## Non-goals

- SCM annotators and `--annotate` (later changes).
- Per-file policy warnings and manifest locations for component findings, until Workbench calls for them are confirmed (see design Open Questions).
- Snippet ranges for matches other than a file's top match.
- Gate behavior, messages or exit codes changing when no new option is given.

## Impact

- New: `services/gate_results/` (model, builder, rules, snippet line ranges), `services/annotators/` (interface and registry)
- Changed: `handlers/evaluate_gates.py` (gate results keep their rows and read errors; results written after next steps), `cli/parser.py`, `api/services/links_service.py` (`WorkbenchLinks.file`)
- Docs: evaluate-gates usage, `openspec/README.md` module table
