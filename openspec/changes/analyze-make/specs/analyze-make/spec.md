# Spec Delta

## Purpose
Define how `analyze` handles a C/C++ project built with make. General behavior is in `analyze-command` and `analyze-ecosystems-and-first-party`.

## ADDED Requirements

### Requirement: Make project
Make MUST be detected by `GNUmakefile`, `makefile` or `Makefile`, need no other option, and use the path first-party strategy. Without `--ecosystem`, it SHALL be selected only when no other registered build tool is detected and the project has C or C++ sources. It MUST need Toolbox 1.8.14 or later and a Linux host.

#### Scenario: Only a Makefile
- **WHEN** the directory has `Makefile`, `src/main.c` and no other build file
- **THEN** make is used

#### Scenario: Maven project with a helper Makefile
- **WHEN** the directory has `pom.xml` and `Makefile` and `-e` is omitted
- **THEN** Maven is used and no choice is asked for

#### Scenario: Python project with a helper Makefile
- **WHEN** the directory has `Makefile` and `pyproject.toml` and no C or C++ sources
- **THEN** make is not selected and `--buildless` is suggested

#### Scenario: Unconfigured tree
- **WHEN** the directory has `configure` or `configure.ac`, no Makefile and no other build file
- **THEN** validation raises `ValidationError` that says to run `./configure` first

#### Scenario: macOS
- **WHEN** `analyze -e make` is run on macOS
- **THEN** validation raises `ValidationError` that says to run on the Linux build host

### Requirement: Make options
`analyze` SHALL accept `--make-path`, `--make-target` and `--make-log`. `--make-log` SHALL select make by itself, MUST name a readable file, and MUST be resolved against the current directory. It MUST be rejected with any other `--ecosystem` value and together with `--make-path`, `--make-target` or `--install`.

#### Scenario: Log and target together
- **WHEN** `analyze --make-log build.log --make-target all` is run
- **THEN** validation raises `ValidationError` that names both options

#### Scenario: Relative log path
- **WHEN** `analyze --path ./app --make-log build.log` is run
- **THEN** Toolbox gets the absolute path of `build.log` in the current directory

### Requirement: Complete make report
A make report SHALL be incomplete when it has a `make_build_incomplete` issue, or when it has no packages and at least one `make_library_unresolved` issue. An empty report with neither issue SHALL be accepted with a warning.

#### Scenario: Nothing was linked
- **WHEN** the report has a `make_build_incomplete` issue
- **THEN** `analyze` stops before it changes Workbench and suggests `make clean` or `--make-log`

#### Scenario: Only the C library is linked
- **WHEN** the report has no packages and neither issue
- **THEN** `analyze` warns that no third-party libraries were found and continues

### Requirement: Libraries without a package
In a report that is not incomplete, each `make_library_unresolved` or `make_library_unowned` issue SHALL be a coverage gap.

#### Scenario: One library is not found
- **WHEN** the report has packages and one `make_library_unresolved` issue
- **THEN** the report is imported and the library is listed under "Not covered"

### Requirement: Linked libraries in the project
A library inside the project SHALL be left to the source scan. When it has no signature match it MUST be listed with the binaries.

#### Scenario: Checked-in archive
- **WHEN** make links `vendor/libfoo.a` and the signature scan has no match for it
- **THEN** it is listed as having no open source match

### Requirement: Buildless make
`--buildless -e make` MUST be rejected, because a Makefile is not a manifest.

#### Scenario: Buildless make
- **WHEN** `analyze --buildless -e make` is run
- **THEN** validation raises `ValidationError` that says make has no manifests to resolve
