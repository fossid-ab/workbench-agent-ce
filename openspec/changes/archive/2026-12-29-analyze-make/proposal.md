# Proposal

> **Status: implemented in 0.16.0.** Needs groups 1 to 4 of `analyze-command-coverage`. Follows Gradle.

## Why

A C/C++ project often has no manifest: its third-party libraries are what the linker is told to link. Since 1.8.14, Toolbox reads them from a `make` build and names the packages that own them.

## What Changes

- `analyze` works in a project with a Makefile, on the Linux host that builds it.
- New `--make-path`, `--make-target` and `--make-log`.
- **Make never competes for detection.** Many projects carry a helper Makefile, so make is chosen only when no other build tool is found.
- **An incomplete make report stops the run** before anything is changed in Workbench.
- Libraries that make links and Toolbox cannot name are coverage gaps.

## Capabilities

### New Capabilities

- `analyze-make`: how `analyze` handles a C/C++ project built with make.

## Non-goals

- macOS and Windows. Toolbox reads the Linux package database.
- CMake and Ninja as build tools. A verbose Ninja log works with `--make-log`.
- Finding header-only libraries. They leave no link step (`analyze-import-search`).

## Impact

- New: `utilities/analyze/ecosystems/make.py`
- Changed: `utilities/toolbox_wrapper.py`
- Wiki: new `analyze-make` page
- Toolbox: 1.8.14 or later
