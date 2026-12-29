# Spec Delta

## ADDED Requirements

### Requirement: Coverage counts
The coverage report SHALL count the manifests, scanned source files, binaries and packages, and the packages without a license. A package without a license MUST NOT be a gap.

#### Scenario: Packages without a license
- **WHEN** 212 packages were found and the KB has no license for 4 of them
- **THEN** the report shows both numbers and lists no gap for them

#### Scenario: Results are not awaited
- **WHEN** `analyze --no-wait` is run
- **THEN** the report says that binaries and stored packages were not checked

### Requirement: Packages that were not stored
After the import, `analyze` SHALL compare the packages in the Toolbox report with those that Workbench stored. Each missing package MUST be a gap.

#### Scenario: Package lost on import
- **WHEN** the Toolbox report has 29 packages and Workbench stored 28 of them
- **THEN** the missing package is listed

### Requirement: Binaries in the source tree
`analyze` SHALL count the native binaries and binary packages in the source scan and list those without a signature match. They MUST NOT be gaps, because a proprietary binary has no match by design. After a project scan it SHALL say that this scan type does not match single archives and name `--signature-scan-type file`.

#### Scenario: Open source jar
- **WHEN** `vendor/gson-2.11.0.jar` is not declared and the signature scan matches it
- **THEN** it is counted and not listed

#### Scenario: Jar after a project scan
- **WHEN** the scan type is `project` and `vendor/gson-2.11.0.jar` has no match
- **THEN** it is listed, with the hint to use `--signature-scan-type file`

#### Scenario: Proprietary library
- **WHEN** `lib/libfoo.so` has no match
- **THEN** it is listed as having no open source match and is not a gap

#### Scenario: Excluded by the user
- **WHEN** a binary is named with `--exclude`
- **THEN** it is not listed

### Requirement: Failing on a coverage gap
`--fail-on-coverage-gap` SHALL make `analyze` raise `ProcessError` when there is a gap. Gaps known from the Toolbox report MUST stop the run before a project or scan is created or changed. Other gaps MUST fail it after the import. Without the option, gaps MUST NOT change the exit code. The option MUST be rejected with `--no-wait`.

#### Scenario: Bad KB login
- **WHEN** KB requests failed and `--fail-on-coverage-gap` is set
- **THEN** `analyze` fails and an existing scan keeps its results

#### Scenario: Package not stored
- **WHEN** Workbench did not store a package and `--fail-on-coverage-gap` is set
- **THEN** the results are imported, the report is printed and `analyze` fails

#### Scenario: Default
- **WHEN** there are gaps and the option is not set
- **THEN** the report lists them and the command succeeds
