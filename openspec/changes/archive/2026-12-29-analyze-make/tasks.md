# Tasks

Verify each task with `pytest -m unit` and the tests it names.

## 1. Make

- [x] 1.1 Import a `Make-Demo-App` report made with a KB: licenses and vulnerabilities are in Workbench
- [x] 1.2 Pass the three make options to Toolbox; argument tests
- [x] 1.3 Add the make analyzer: last-resort detection, Linux check, log rules, report check, gaps, exclusions, Toolbox 1.8.14; unit tests for every scenario in the spec
- [x] 1.4 Moved to `analyze-coverage-gate`: Add report fixtures captured from `Make-Demo-App`: complete, built tree, macOS
- [x] 1.5a Functional run in the `Make-Demo-App` image: a dry run, an already built tree and `--make-log` each give 29 packages
- [x] 1.5b The same with access to dependency data in the KB
- [x] 1.6a Help text and an example with `--make-log`
- [x] 1.6b Wiki text written; it is published with the release

- [x] 1.7 Moved to `analyze-coverage-gate`: Add a checked-in open source archive to `Make-Demo-App` and record what each signature scan type finds

## 2. Baseline

- [x] 2.1 Added to `openspec/README.md` and validated with `--strict`
