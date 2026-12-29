# Tasks

Verify each task with `pytest -m unit` and the tests it names.

## 1. Gradle

- [x] 1.1a Create a multi-project Gradle sample in ProjectMix (`Gradle-Demo-App`)
- [x] 1.1b Moved to `analyze-coverage-gate`: Record what the report holds when one subproject fails
- [x] 1.2 Add the Gradle analyzer: detection, options, wrapper, exclusions; unit tests for every scenario in the spec, Windows wrapper included
- [x] 1.3 Help text and examples; argument parsing tests
- [x] 1.4 Functional run on the sample against a real Workbench: packages match `./gradlew dependencies`
- [x] 1.5 Wiki text written; it is published with the release
- [x] 1.6 Leave out packages that only test or annotation processor configurations use; unit tests and a functional run

## 2. Baseline

- [x] 2.1 Added to `openspec/README.md` and validated with `--strict`
