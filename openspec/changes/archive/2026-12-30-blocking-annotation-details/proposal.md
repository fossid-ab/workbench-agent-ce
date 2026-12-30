# Proposal

## Why

`detailed` annotations list everything the gates found, including what does not fail the job, so the items someone must fix are hard to pick out. The summaries also leave things out: security counts CVEs rather than components, approvals skip approved and unrequested components, and policy never says which files or dependencies are affected. One module builds summaries and findings together, so neither can change alone, and an error in one finding loses every annotation.

## What Changes

The rule: **the summary says what is there, the details say what must be fixed.**

- **Summary, always, every gate:** pending files; files and dependencies with policy warnings; components with vulnerabilities by worst severity, with the CVE total and VEX-suppressed count; components in all four approval statuses. It makes no Workbench calls beyond the gates' own.
- **Details, in `detailed` mode:** only findings that fail the job under the `--fail-on-*` options. Extra Workbench calls are made only for gates that fail.
- **Policy details** name each file and dependency, with the rules it breaks.
- **Messages** say what was found and what to do, in plain words, the same in every SCM. Details are grouped by what fails the job: a file, a severity, an approval status.
- `detailed` means the summary plus the details in every target except `sarif`, which holds only findings with a file. GitLab's detailed report gains the summary entries.
- GitLab severity in details follows risk, since every detail fails the job.
- The GitHub step summary and the JSON follow the same rule: gate counts always, findings in `detailed` mode.
- A gate that fails because Workbench does not support it gets an annotation; today it gets none.
- The gate results builder is split into a summary step and a detail step, with one module per gate.

Annotations and the gate results JSON are in no release yet, so nothing released changes.

## Capabilities

### New Capabilities

- (none)

### Modified Capabilities

- `gate-results`: summaries for every gate, blocking-only findings and their grouping, policy findings per file, message texts.
- `scm-annotations`: gate notes from summaries, what `detailed` holds, GitLab severity.
- `evaluate-gates-command`: what `--annotation-mode` fetches and its notice when no gate can fail.

## Non-goals

- Changing which gates pass or fail, or the exit code.
- Splitting annotators by gate. They render any finding the same way.
- Diff scoping (`annotation-diff-mode`), which is updated to build on this.
- A list of non-blocking items. Workbench and `show-results` have it.

## Impact

- Changed: `services/gate_results/` (the builder becomes a package of steps), `services/annotators/` (`notes`, `github`, `gitlab`), `handlers/evaluate_gates.py`, `cli/parser.py`, the JSON schema, its reference and example.
- New read-only API call, in `api/clients/scans` and `PolicyService`: `scans/get_files_under_policy_rule`. This is the one change to the HTTP layer.
- Docs: wiki pages for annotations, GitHub and GitLab.
- Depends on PR #58, and on `github-annotations` and `gitlab-annotations` being archived first.
