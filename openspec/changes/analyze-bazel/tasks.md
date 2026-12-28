# Tasks

Verify each task with `pytest -m unit` and the tests it names.

## 1. Bazel

- [x] 1.1 Create a small Bazel sample in ProjectMix with one external dependency and one `java_import`; record what the graph and the source list hold
- [ ] 1.2 Show the target in the coverage report; unit test
- [x] 1.3 Report unchecked manifests as a gap without `-e bazel`; unit test
- [ ] 1.4 Functional run on the sample against a real Workbench
- [ ] 1.5 Wiki: the Bazel part of `analyze`

## 2. Baseline

- [ ] 2.1 Add `analyze-bazel` to `openspec/README.md`; `openspec validate analyze-bazel --strict` passes
