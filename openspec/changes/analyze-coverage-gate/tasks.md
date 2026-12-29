# Tasks

Verify each task with `pytest -m unit` and the tests it names.

## 1. Coverage report

- [ ] 1.1 Add the counts of manifests, source files and packages without a license; unit tests
- [ ] 1.2 Show the Bazel target next to the scanned files; unit test
- [ ] 1.3 Compare the report's packages with `get_dependency_analysis_results` after the import; tests with one missing and with an epoch version
- [ ] 1.4 Add `utilities/analyze/binaries.py`: find binaries and look up matches; tests with a jar, an ELF header and more than 200 binaries
- [ ] 1.5 Add `--fail-on-coverage-gap`; tests that report gaps stop before Workbench and the others after the import
- [ ] 1.6 Functional run on `maven-sample-demo`: with `file` both binaries match; with `project` both are listed with the hint

## 2. Checks carried over from the archived `analyze` changes

- [ ] 2.1 Gradle: record what the report holds when one whole subproject fails
- [ ] 2.2 Build the Go and .NET samples with their own tools and compare
- [ ] 2.3 make: add report fixtures captured from `Make-Demo-App` (complete, built tree, macOS)
- [ ] 2.4 make: add a checked-in open source archive to `Make-Demo-App` and record what each signature scan type finds
- [ ] 2.5 Maven: decide whether a package version that does not exist should be a gap. Maven accepts it, and it is imported without a word

## 3. Docs

- [ ] 3.1 Wiki `analyze`: the counts, binaries and `--fail-on-coverage-gap`
