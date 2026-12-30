# Tasks

## 0. Before starting

- [x] 0.1 PR #58 merged; rebase this branch on `main`
- [ ] 0.2 `github-annotations` and `gitlab-annotations` archived, so their requirements are in `openspec/specs/`
- [ ] 0.3 Open questions in design.md settled
- [ ] 0.4 Update `annotation-diff-mode`: it assumes the JSON and step summary hold every finding

## 1. Split the builder, same output

- [x] 1.1 Save every target's output in both modes, for the example, unreadable gates and a clean scan, as a comparison test
- [x] 1.2 Move each gate's code to `gate_results/gates/`, with `common.py` for shared helpers; 1.1 passes unchanged
- [x] 1.3 Extend `test_boundaries.py`: only `lookups.py` calls Workbench, and gate modules do not import each other

## 2. Summaries on their own

- [x] 2.1 `build_summary` and `summarize` per gate, from gate reads only
- [x] 2.2 Security counts components by worst severity; approvals give all four statuses; `breakdown` in the model, schema, reference and example
- [x] 2.3 `notes.py` reads gate entries only; a note for every gate that fails the job, with a test for unsupported approvals
- [x] 2.4 Test: existing note ids are unchanged

## 3. Blocking details

- [x] 3.1 `add_details`: only blocking findings, only in `detailed` mode; no lookups for a gate that does not fail
- [x] 3.2 An error in `add_details` warns and keeps the summary annotations; test with a gate module that raises
- [x] 3.3 Notice when `detailed` is used and no `--fail-on-*` option is given

## 4. Policy details

- [x] 4.1 `get_files_under_policy_rule` in the scans client and `PolicyService`, with its long-timeout entry, schema notes, unit tests and a live test
- [x] 4.2 Policy files and dependencies in `lookups.py`, checked against the gate's counts, with the fallback
- [x] 4.3 Findings per file and for dependencies, listing the rules; tests for a file under two rules, a mismatch and a failed call

## 5. Messages

- [x] 5.1 `action` on findings (gate entries: done with 2.1), in the model, schema, reference and example
- [x] 5.2 Finding texts (gate texts: done with 2.1) from the `gate-results` spec; table-driven tests for each text, singular and plural, and missing license, reason and component
- [x] 5.3 One finding per rejected component; other statuses grouped
- [x] 5.4 Update the rule names and descriptions in `rules.py` to the same words
- [ ] 5.5 Test a linked `message.text` in code scanning on a pull request, in the review comment and the check annotation; keep the plain URL if either shows it raw

## 6. Annotators

- [x] 6.1 GitHub: gate table always, findings table in `detailed`
- [ ] 6.2 GitLab: notes plus findings in `detailed` (done with 3.2); details graded by risk. Agree with the GitLab annotator's maintainer first
- [x] 6.3 Annotators show `summary` and `action`, linked where the SCM renders links
- [x] 6.4 Handler tests for each target and mode

## 7. Validation and docs

- [x] 7.1 Linters, unit, integration and API tests, `npx openspec validate blocking-annotation-details --type change --strict`
- [x] 7.2 Live: a scan with pending files, policy warnings in files and dependencies, and vulnerabilities
- [ ] 7.3 A GitHub pull request and a GitLab merge request in `detailed` mode
- [ ] 7.4 (written, not published: publish once this change is merged) Wiki: what each mode shows, and to use the same `--fail-on-*` options on the default branch
