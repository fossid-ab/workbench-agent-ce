# Proposal

> **Status: proposed.** The command as a whole. Each build tool has its own change: `analyze-maven`, `analyze-bazel`, `analyze-gradle`, `analyze-make`.

## Why

`analyze` exists to find every third-party component in an application, so that its licenses and vulnerabilities can be tracked. The dependency graph finds what is declared. The signature scan finds what was copied in. A component that both miss is never tracked, and today the command still ends with "finished successfully".

Runs against a test Workbench showed where that happens:

- An npm frontend and a Python tool beside a Maven build were not analyzed.
- Source in a folder named `build`, `dist`, `out` or `target` is not scanned. A project checked out *under* such a folder uploads no files at all.
- A committed, undeclared `gson` jar was not found. The KB has it, but `analyze` always scans in projectscan mode, which misses it.
- Every KB request failed with 401. The run reported success.

## What Changes

- **The whole project is analyzed.** `analyze` moves to Toolbox's `--resolver manager`. The build tool resolves its own build and the KB resolves every other manifest. `-e` limits the run to one build, as today.
- **Source is skipped by location, not by name.** Only a build tool's output folder, next to its build file, is left out.
- **`--signature-scan-type file|project`.** `file` is the default: it finds libraries copied into other code and single files such as jars. `project` gives fewer matches to review.
- **A failed Maven or Gradle build falls back to its manifests.** The run continues, and a gap says why. `--no-buildless-fallback` stops the run before anything is changed in Workbench. make and Bazel have no fallback and always stop.
- **A coverage report ends every run.** It lists manifests that could not be analyzed, folders that were skipped, packages without a license, and packages that Workbench did not store.
- **Binaries without an open source match are counted and listed.** They can be proprietary, so they are not a failure.
- **`--fail-on-coverage-gap`** fails the run on a gap, for CI.
- **One analyzer per build tool**, with its own spec. The handler stays generic.
- **`--install`** is the new name of `--force-pipeline-build`. The old name keeps working.

## Capabilities

### Modified Capabilities

- `analyze-command`: the signature scan type, the dependency result, the fallback for a failed build tool, and the coverage report.
- `analyze-ecosystems-and-first-party`: the contract every build tool follows.
- `toolbox-dependency-analysis`: manager mode, report issues, and resolver keys in a repository's settings file.
- `upload-and-temporary-data`: exclusions are relative to the project and build output is found by location.

## Non-goals

- Unpacking or decompiling binaries.
- Identifying proprietary binaries. The KB holds open source.
- Claiming that a scan is complete. The report lists known gaps only.
- Changing the default signature scan type. It is an open question in the design.
- Rules for a single build tool.

## Impact

- New: `utilities/analyze/{report,coverage,binaries}.py`
- Changed: `handlers/analyze.py`, `utilities/{toolbox_wrapper,upload_data_prep}.py`, `utilities/analyze/`, `cli/`
- Manager mode needs Toolbox 1.8.14. 1.7.11 stays the minimum.
- Projects with several manifests get more dependencies.
