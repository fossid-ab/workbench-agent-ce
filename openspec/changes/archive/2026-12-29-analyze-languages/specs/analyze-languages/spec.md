# analyze-languages Specification

## Purpose
Define what `analyze` knows about the source tree of each language, whichever build tool resolves its dependencies. Languages with more than output rules have their own capability.

## ADDED Requirements

### Requirement: Rules of every language
`analyze` SHALL apply the rules of all known languages to every source scan of a project tree, for uploads and blind scans, with any build tool and with `--buildless`. Each folder left out MUST be named with its reason in the coverage report.

#### Scenario: Mixed project
- **WHEN** a Maven project has `web/node_modules`, `tools/.venv` and `target`
- **THEN** all three are left out and named

### Requirement: Location or content decides
A folder with a name that source code can also have MUST be left out only because of what is beside it, inside it or above it. When no rule applies, the folder SHALL be scanned.

#### Scenario: Source with the name of an output folder
- **WHEN** a Rust project has `target/` beside `Cargo.toml` and `src/target/mod.rs`
- **THEN** `target/` is left out and `src/target/mod.rs` is scanned

#### Scenario: No build file
- **WHEN** a tree has `build/planner.py` and no build file beside `build`
- **THEN** the file is scanned

### Requirement: Installed packages
Folders that a package manager filled SHALL be left out, because the dependency list names what they hold. Manifests inside them MUST NOT be gaps. A folder that only has the name of one MUST be scanned.

#### Scenario: Vendor folder made by hand
- **WHEN** `vendor/libx/x.php` is beside `composer.json` and there is no `vendor/composer/installed.json`
- **THEN** it is scanned

### Requirement: Manifests that were not analyzed
`analyze` SHALL look for manifests in the scanned files that are below a folder Toolbox does not read, such as `vendor` or `build`, and MUST list each such folder as a coverage gap with the number of manifests. Manifests that the build tool reads itself MUST NOT be counted.

#### Scenario: Copied library with a manifest
- **WHEN** `vendor/libx/package.json` is scanned
- **THEN** `vendor` is listed as a gap with one manifest

#### Scenario: Maven module
- **WHEN** Maven ran and `build/tools/pom.xml` is in the tree
- **THEN** it is not counted

### Requirement: Other languages
These SHALL be left out: for Rust, `target` beside `Cargo.toml`; for .NET, `bin` and `obj` beside a project file and `packages` beside a solution file; for PHP, `vendor` written by Composer; for Ruby, `vendor/bundle` beside `Gemfile`.

#### Scenario: Built .NET project
- **WHEN** `App/App.csproj`, `App/bin/` and `App/obj/` exist
- **THEN** `App/bin` and `App/obj` are left out
