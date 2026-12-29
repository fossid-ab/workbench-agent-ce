# Tasks

Each group can be released by itself. Verify each task with `pytest -m unit` and the tests it names.

## 1. Stop losing source files

- [x] 1.1 Compare exclusions with the path relative to the project in `upload_data_prep.py`; tests for `scan` and `analyze` on a project under `build/` and under `.vscode/`
- [x] 1.2 Replace `PATH_BUILD_EXCLUDES` with output folders by location; tests for `com/acme/build`, `dist/` and an output folder beside its build file, for upload and blind scan
- [x] 1.3 Stop with a clear message when the archive would be empty; handler test
- [x] 1.4 Add `--signature-scan-type` with `file` as default and `--use-projectscan` as its other name; parsing and conflict tests, and a functional run with `file` where both jars in `maven-sample-demo/vendor/` have a match
- [x] 1.5 Return what was skipped and why from the archive and staging code; unit tests
- [x] 1.6 Match folder patterns in `.gitignore` by whole name, and `/name` only at the root; tests for `/build`, `/build/` and `mybuild`

## 2. Make failures visible

- [x] 2.1 Add `utilities/analyze/report.py`; tests on `tests/fixtures/analyzer-result.json`, an unknown issue kind and no issues list
- [x] 2.2 Print the dependency result after Toolbox, with KB failures as one line; handler tests

## 3. Analyzers and the whole project

- [x] 3.0 Extend `AnalyzeEcosystem` with the steps in design decision 8 and derive the buildless checks from the analyzers' options; the existing tests pass

- [x] 3.1 Refuse `da_resolver` keys in a repository's settings file; tests for plain, dotted and nested keys. Before 3.2
- [x] 3.2 Add manager mode to `toolbox_wrapper.py`, used with Toolbox 1.8.14 or later, and pipeline mode below it; stop on `manager_resolution_failed`; argument and handler tests
- [x] 3.3 Add `--install` with `--force-pipeline-build` as its other name; parsing tests
- [x] 3.4 Suggest `--buildless` when no build tool is found; validation tests

## 4. Coverage report

- [x] 4.1 Add `utilities/analyze/coverage.py`: known gaps, skipped folders and manifests left out; unit tests
- [x] 4.1b Moved to `analyze-coverage-gate`: Add the counts of manifests, source files and packages without a license
- [x] 4.2 Moved to `analyze-coverage-gate`: Compare the report's packages with `get_dependency_analysis_results` after the import; test with one missing
- [x] 4.3 Moved to `analyze-coverage-gate`: Add `utilities/analyze/binaries.py`: find binaries and look up matches; tests with a jar, an ELF header and more than 200 binaries
- [x] 4.4 Moved to `analyze-coverage-gate`: Add `--fail-on-coverage-gap`; tests that report gaps stop before Workbench and the others after the import
- [x] 4.5 Moved to `analyze-coverage-gate`: Functional run on `maven-sample-demo`: with `file` both binaries match; with `project` both are listed with the hint

- [x] 4.6 List manifests in scanned folders that were not analyzed, and `node_modules` without a `package.json`; unit tests
- [x] 4.7 Analyze manifests when there is no build, run Maven and Gradle together, and choose a build tool by its options; unit tests and functional runs
- [x] 4.8 Follow the FDA settings for dependency scopes, also for Gradle; unit tests and functional runs
- [x] 4.9 Leave broken archives out of the upload and list them; unit tests, and a functional run on a repository that failed before
- [x] 4.10 Read the manifests when Maven or Gradle fails, with `--no-buildless-fallback` to stop; unit tests and functional runs
- [x] 4.11 Read `node_modules` when no folder has its `package.json`, and explain a saved login on a 401; unit tests and a functional run

## 5. Docs

- [x] 5.1 Wiki text written; it is published with the release
- [x] 5.2 Test both signature scan types on larger repositories and settle the default (design decision 5)
- [x] 5.3 `openspec validate analyze-command-coverage --strict` passes
