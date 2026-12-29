# Proposal

> **Status: implemented in 0.16.0.** Needs groups 1 to 3 of `analyze-command-coverage`. First of the new build tools.

## Why

Toolbox extracts Gradle graphs, and the agent's Toolbox wrapper can already pass `--gradle-path` and `--gradle-project`. `analyze` does not offer it: a Gradle project gets "No supported build tool detected".

## What Changes

- `analyze` works in a Gradle project with no extra flag and uses the project's wrapper.
- New `--gradle-path` and `--gradle-project`.
- `.gradle`, and `build` and the wrapper next to a Gradle build file, are left out of the source scan.

## Capabilities

### New Capabilities

- `analyze-gradle`: how `analyze` handles a Gradle project.

## Non-goals

- Configuration filters and extra build arguments.
- Gradle projects without a build file at the root of `--path`.

## Impact

- New: `utilities/analyze/ecosystems/gradle.py`
- Wiki: new `analyze-gradle` page
- Toolbox: 1.7.11 or later
