# Tasks

Verify each task with `pytest -m unit` and the tests it names.

## 1. Gradle

- [x] 1.1a Create a multi-project Gradle sample in ProjectMix (`Gradle-Demo-App`)
- [ ] 1.1b Record what the report holds when one subproject fails
- [x] 1.2 Add the Gradle analyzer: detection, options, wrapper, exclusions; unit tests for every scenario in the spec, Windows wrapper included
- [x] 1.3 Help text and examples; argument parsing tests
- [x] 1.4 Functional run on the sample against a real Workbench: packages match `./gradlew dependencies`
- [ ] 1.5 Wiki: `analyze-gradle`, the build tool table in `analyze`
- [x] 1.6 Leave out packages that only test or annotation processor configurations use; unit tests and a functional run

## 2. Baseline

- [ ] 2.1 Add `analyze-gradle` to `openspec/README.md`; `openspec validate analyze-gradle --strict` passes
