# Proposal

> **Status: proposed, nothing is built.** Split from `analyze-command-coverage`, which shipped the coverage report.

## Why

Every `analyze` run ends with what its results do not include. Three things are still missing from that report: binaries that no scan could name, packages that Workbench did not store, and numbers to judge the rest by. A pipeline also cannot fail on a gap, so in CI nobody may read it.

## What Changes

- **Counts** of manifests, source files, binaries, packages, and packages without a license.
- **Binaries without an open source match are listed.** They can be proprietary, so they are not a gap.
- **Packages that Workbench did not store** are a gap.
- **`--fail-on-coverage-gap`** fails the run on a gap, for CI.

## Capabilities

### Modified Capabilities

- `analyze-command`: counts, binaries, stored packages and the new option.
- `analyze-make`: linked libraries inside the project.
- `analyze-bazel`: the target in the coverage report.

## Non-goals

- Unpacking or decompiling binaries, or identifying proprietary ones.
- Failing by default. It would break pipelines that pass today.
- Failing on an import that nothing explains (`analyze-import-search`).

## Impact

- New: `utilities/analyze/binaries.py`
- Changed: `utilities/analyze/coverage.py`, `handlers/analyze.py`, `cli/`
- Wiki: `analyze`
