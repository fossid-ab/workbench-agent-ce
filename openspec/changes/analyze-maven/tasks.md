# Tasks

Verify each task with `pytest -m unit` and the tests it names.

## 1. Maven

- [x] 1.1 Leave out `target` and `.mvn/wrapper` next to `pom.xml`; tests for a module and for a package named `target`
- [x] 1.2 Add the Java hint when Maven's version call fails; test with the message from Toolbox 1.8.17
- [x] 1.3 Functional run on Maven with npm and Python: every package is in Workbench, and `-e maven` gives the same Maven packages as before
- [ ] 1.4 Run a project with a version that does not exist, with a KB, and record what the report says
- [ ] 1.5 Wiki: the Maven part of `analyze`

## 2. Baseline

- [ ] 2.1 Add `analyze-maven` to `openspec/README.md`; `openspec validate analyze-maven --strict` passes
