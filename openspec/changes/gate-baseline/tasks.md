# Tasks

## 1. Before building

- [ ] 1.1 Find out how often a scan lacks a dependency, and what Workbench does about it
- [ ] 1.2 Compare policy warnings of two scans in a project with policy rules
- [ ] 1.3 Compare the default branch and a pull request of a real project: right answers, and the time it takes
- [ ] 1.4 Decide the open questions in design.md

## 2. Baseline

- [ ] 2.1 Compare the reads of two scans for each gate, with tests
- [ ] 2.2 `--baseline-scan`, its pre-flight and its fallback
- [ ] 2.3 Known counts in the gate results, schema, summaries and console
- [ ] 2.4 Docs: scan the default branch after each merge, reuse its identifications, and name it as the baseline
- [ ] 2.5 Run in a GitLab merge request and a GitHub pull request, in both modes

## 3. Checks carried over from the archived gate changes

These are about `summary` and `detailed` mode, which are built.

- [ ] 3.1 GitHub: run on a push to main and by `workflow_dispatch` in `detailed` mode, and check the annotations, step summary and code scanning upload
- [ ] 3.2 GitHub: check the severity and placement of dependencies in code scanning
- [ ] 3.3 GitHub: check a linked `message.text` in the review comment and the check annotation of a pull request; keep the plain URL if either shows it raw
- [ ] 3.4 GitLab: run a merge request in `detailed` mode
- [ ] 3.5 GitLab: decide with the annotator's maintainer whether findings are graded by risk. Today each one is `blocker`, because each fails the job
- [ ] 3.6 Decide whether a gate that found only components without an approval request gets a note. Today it does
- [ ] 3.7 Wiki: publish what each mode shows, and the advice to use the same `--fail-on-*` options on the default branch
- [ ] 3.8 GitLab: show a gate's note only when none of its findings is listed, so one problem is not in the report twice
