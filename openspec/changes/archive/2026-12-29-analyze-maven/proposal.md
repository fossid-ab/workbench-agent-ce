# Proposal

> **Status: implemented in 0.16.0.** Needs groups 1 to 3 of `analyze-command-coverage`.

## Why

Maven works in `analyze` today, but its rules are one sentence in a shared spec. Runs on `maven-sample-demo` and small test projects showed what is worth writing down, and what to fix: other manifests in the repository are left out, `target` is skipped by name anywhere in the tree, and a missing Java runtime is reported as a broken Maven.

## What Changes

- Maven gets its own spec: detection, the wrapper, options, output folder and failures.
- Without `-e`, the rest of the repository is analyzed too, through manager mode.
- Only a `target` folder next to a `pom.xml` is skipped.
- When Maven cannot start, the message also names Java and `JAVA_HOME`.

## Capabilities

### New Capabilities

- `analyze-maven`: how `analyze` handles a Maven project.

## Non-goals

- Maven profiles and scopes. FDA settings cover them.
- Building the project by default.

## Impact

- `utilities/analyze/ecosystems/maven.py`
- Wiki: `analyze`
