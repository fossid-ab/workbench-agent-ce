# Proposal

## Why

On GitLab, reviewers look at the merge request, not the job log. The Code Quality widget shows findings from any tool that writes a CodeClimate JSON report to `artifacts:reports:codequality`. `evaluate-gates` already knows which files of a scan are pending identification and how many license policy warnings it has; it should write that report itself instead of each pipeline carrying a converter script.

GitLab output is one of several CI outputs the agent will need, so it is built as its own component that a smaller build can leave out.

## What Changes

- `evaluate-gates` gains two GitLab report flags, at most one per run:
  - `--gitlab-code-quality PATH`: each pending file's finding names its top KB match and that match's license, and is `critical` when the license is strong or weak copyleft, `minor` otherwise. One Workbench call per pending file.
  - `--gitlab-code-quality-fast PATH`: no top matches; pending files are `major`. No Workbench calls beyond the gates' own.
- The report is built from the gate results: the pending-files gate's paths and the policy gate's total. It is written after the summary, whether the gates pass or fail, so `artifacts:when: always` keeps it on a failed job.
- The policy warnings are one `major` finding on the project as a whole (path `.`). Each finding ends with the Workbench page where it is resolved.
- New package `workbench_agent/gitlab/`: `ScanFindings` (the component's input), the collector that builds it, and the Code Quality writer. `ScanFindings` is the contract a future JSON output of the agent fills to feed this component.
- A build without that package keeps `evaluate-gates` working; the GitLab flags then fail validation with an error saying the component is not included.
- `WorkbenchLinks.file(path)` opens one file in the Workbench audit view (2026.1+; older versions get the pending list).
- Gate results, exit codes and console output are unchanged.

## Capabilities

### New Capabilities

- (none)

### Modified Capabilities

- `evaluate-gates-command`: adds the optional GitLab Code Quality report.

## Non-goals

- Vulnerabilities and component approvals: a GitLab security report is a later output.
- Other GitLab outputs (security, license, merge request notes) and other CI systems.
- Reading `ScanFindings` from a JSON file.
- Severity that follows `--fail-on-*`.
- Per-file locations for policy warnings.

## Impact

- New: `gitlab/__init__.py`, `gitlab/model.py`, `gitlab/collector.py`, `gitlab/code_quality.py`
- Changed: `handlers/evaluate_gates.py`, `cli/parser.py`, `cli/validators.py`, `api/services/links_service.py` (`WorkbenchLinks.file`)
- Tests: `tests/unit/gitlab/`, `tests/unit/handlers/test_evaluate_gates_gitlab.py`, `tests/unit/cli/test_gitlab_code_quality_args.py`, `tests/api/services/links/test_links_service.py`
