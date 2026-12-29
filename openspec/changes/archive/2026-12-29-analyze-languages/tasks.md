# Tasks

Verify each task with `pytest -m unit` and the tests it names.

## 1. Rules

- [x] 1.1 Rules by what is beside, inside or above a folder; one tree walk for uploads and blind scans in `upload_data_prep.py`
- [x] 1.2 Add `utilities/analyze/languages.py`; one built tree per language in `test_languages.py`, and the trees that must be scanned completely
- [x] 1.3 Honor `!` exceptions in `.gitignore`; tests with `!**/src/main/**/build/` and `!libs/*.jar`
- [x] 1.4 List manifests that were not analyzed, and `node_modules` without a manifest; `test_coverage.py`

## 2. Samples

- [x] 2.1 Add Gradle, Python, Go, Rust, .NET, Bazel and mixed samples to ProjectMix, each with a README that says what to expect
- [x] 2.2 Build Gradle, Python, Rust, Bazel and the mixed sample, and analyze every sample on a real Workbench
- [x] 2.3 Moved to `analyze-coverage-gate`: Build the Go and .NET samples with their own tools and compare
- [x] 2.4 Repeat with a Knowledge Base login that can read dependency data

## 3. Docs

- [x] 3.1 Wiki text written; it is published with the release
- [x] 3.2 Added to `openspec/README.md` and validated with `--strict`
