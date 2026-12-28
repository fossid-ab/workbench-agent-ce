# Proposal

> **Status: proposed.** Needs groups 1 to 4 of `analyze-command-coverage`.

## Why

Bazel is the one build tool where `analyze` scans a list of files and not the whole tree. Its rules are spread over shared specs. That also hides what a Bazel run does not look at: files and manifests that the target does not use.

## What Changes

- Bazel gets its own spec: the target, the options and the source list.
- The coverage report says that the source scan covers the target only.
- Without `-e bazel`, manifests outside the build are a coverage gap, because Bazel runs in pipeline mode.

## Capabilities

### New Capabilities

- `analyze-bazel`: how `analyze` handles a Bazel workspace.

## Non-goals

- Manager mode for Bazel.
- Several targets in one run.

## Impact

- `utilities/analyze/ecosystems/bazel.py`, `utilities/analyze/coverage.py`
- Wiki: `analyze`
