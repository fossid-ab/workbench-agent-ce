# Proposal

> **Status: implemented on the branch, not released.** Complements the build tool changes (`analyze-maven`, `analyze-gradle`, `analyze-bazel`, `analyze-make`).

## Why

A build tool spec says how dependencies are resolved. Some rules do not depend on that. A `.venv` is never the application's own code, whether Python is the whole project or a script folder beside a Maven build. Python has no build tool in `analyze`, so its rules had no home.

`analyze` runs where the application was just built, so the tree is full of output. With rules for Maven and Gradle only, a built Rust, .NET, Python or sbt project sent its output and its installed packages to the signature scan.

## What Changes

- **Each language describes its source tree:** output folders and files, installed packages, manifests, and whether its imports can be searched.
- **All languages apply to every run**, with any build tool and with `--buildless`.
- **Location or content decides, not the name alone.** `target` beside `Cargo.toml` is output; `src/target/` is source.
- **Installed packages are left out where a manifest names them,** such as a virtual environment or a `vendor` folder written by `go mod vendor`. A hand-made `vendor` folder is scanned.
- **Manifests in the scanned files that were not analyzed are reported.**

## Capabilities

### New Capabilities

- `analyze-languages`: the rules that all languages share, and the languages that need only a line.
- `analyze-java`, `analyze-python`, `analyze-go`, `analyze-javascript`, `analyze-c-cpp`: what is special about each.

## Non-goals

- New build tools for Python, Go or npm. The Knowledge Base resolves their manifests.
- Options to turn a rule off. `--exclude` adds to the rules; nothing removes one yet.
- The `scan` and `blind-scan` commands. They keep their own exclusions.

## Impact

- New: `utilities/analyze/languages.py`
- Changed: `utilities/upload_data_prep.py`, `utilities/analyze/{first_party,coverage}.py`
- Samples: `Gradle-`, `Python-`, `Go-`, `Rust-`, `DotNet-`, `Bazel-` and `Mixed-Demo-App` in ProjectMix
