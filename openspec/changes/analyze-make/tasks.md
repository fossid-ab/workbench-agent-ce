# Tasks

Verify each task with `pytest -m unit` and the tests it names.

## 1. Make

- [ ] 1.1 Import a `Make-Demo-App` report made with a KB: check licenses and vulnerabilities; settle problems before 1.2
- [x] 1.2 Pass the three make options to Toolbox; argument tests
- [x] 1.3 Add the make analyzer: last-resort detection, Linux check, log rules, report check, gaps, exclusions, Toolbox 1.8.14; unit tests for every scenario in the spec
- [ ] 1.4 Add report fixtures captured from `Make-Demo-App`: complete, built tree, macOS
- [x] 1.5a Functional run in the `Make-Demo-App` image: a dry run, an already built tree and `--make-log` each give 29 packages
- [ ] 1.5b The same with access to dependency data in the KB: check the licenses
- [x] 1.6a Help text and an example with `--make-log`
- [ ] 1.6b Wiki: `analyze-make`, with a CI example that uses `--make-log`

- [ ] 1.7 Add a checked-in open source archive to `Make-Demo-App` and record what each signature scan type finds

## 2. Baseline

- [ ] 2.1 Add `analyze-make` to `openspec/README.md`; `openspec validate analyze-make --strict` passes
