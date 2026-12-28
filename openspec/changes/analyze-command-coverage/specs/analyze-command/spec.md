# Spec Delta

## ADDED Requirements

### Requirement: Signature scan type
`analyze` SHALL accept `--signature-scan-type` with `file` or `project`. `file` MUST be the default and runs the classic file scan; `project` runs Workbench in projectscan mode. The type SHALL apply to uploaded and blind scans. `--use-projectscan` SHALL be accepted as another name for `project`, and MUST be rejected together with `file`.

#### Scenario: Default
- **WHEN** `analyze` runs without the option
- **THEN** Workbench runs a file scan

#### Scenario: Undeclared jar
- **WHEN** `analyze` runs without the option on a tree with an undeclared jar that the KB knows
- **THEN** the jar has a signature match in the scan

#### Scenario: Contradicting options
- **WHEN** `analyze --signature-scan-type file --use-projectscan` is run
- **THEN** validation raises `ValidationError` that names both options

### Requirement: Dependency scopes
Which scopes are reported, such as development, test and build dependencies, SHALL be decided by FDA's settings only: `fossid.conf`, the project's Dependency Analysis settings in Workbench, and `fossid-settings.toml` in the project, where later ones win. `analyze` MUST NOT have its own option for it. When `analyze` itself removes packages from a report to apply these settings, it MUST print how many.

#### Scenario: Default
- **WHEN** no setting turns on test dependencies
- **THEN** packages used only by tests are not in the imported report

#### Scenario: Project setting in Workbench
- **WHEN** the project turns on test dependencies for Java
- **THEN** the packages that only Java tests use are in the imported report

### Requirement: Dependency result
After Toolbox finishes, `analyze` SHALL print the number of packages found and, for each dependency graph, who resolved it and the number of direct packages in each scope.

#### Scenario: Build tool and Knowledge Base in one report
- **WHEN** Maven resolved the backend and the Knowledge Base resolved a `package.json`
- **THEN** the Maven graph is shown as resolved by the build tool and the NPM graph as resolved by the Knowledge Base

### Requirement: Failed dependency analysis
When a build tool failed, or the ecosystem judges the report incomplete, `analyze` SHALL raise `ProcessError` before it creates or changes a project or scan. The message MUST give the cause from the report and the next step.

#### Scenario: Build tool is missing
- **WHEN** Toolbox exits 0 with a `manager_resolution_failed` issue because `mvn` was not found
- **THEN** `analyze` fails, nothing is uploaded or imported, and the message names the error and `--buildless`

### Requirement: Coverage report
`analyze` SHALL end every run with a coverage report, whether or not `--show-summary` is set. It MUST count manifests, scanned source files, binaries and packages, list each known gap with its cause, and name the folders that were skipped and why. Without gaps it MUST say that there are no known gaps, and MUST NOT call the result complete.

#### Scenario: Gaps found
- **WHEN** one manifest could not be parsed and one dependency was not resolved
- **THEN** both are listed with their cause

#### Scenario: No gaps
- **WHEN** nothing is missing
- **THEN** the report ends with `No known gaps.`

#### Scenario: Results are not awaited
- **WHEN** `analyze --no-wait` is run
- **THEN** the report covers manifests and skipped folders and says that binaries and stored packages were not checked

#### Scenario: Older Toolbox
- **WHEN** Maven was detected without `-e`, Toolbox is older than 1.8.14, and the tree has `web/package.json`
- **THEN** the report has a gap that names the file and the Toolbox version that is needed

### Requirement: Known gaps
These SHALL be gaps: a manifest in the scanned tree that was not analyzed, manifests outside the build that could not be checked, a dependency that could not be resolved, a failed KB request, any other issue that Toolbox marks as an error, and a package in the report that Workbench did not store. Failed KB requests MUST be one entry with the count and the error.

#### Scenario: Knowledge Base refuses the login
- **WHEN** 46 KB requests failed with 401
- **THEN** the report has one gap that names the count, the error and Toolbox's access to dependency data

#### Scenario: Second build fails
- **WHEN** Maven succeeds and the Gradle build next to it fails
- **THEN** the run continues, and a gap says that only the Gradle manifests were read and why

#### Scenario: Unknown error
- **WHEN** the report has an error of a kind that CE does not know
- **THEN** it is listed with Toolbox's own message

#### Scenario: Package lost on import
- **WHEN** the Toolbox report has 29 packages and Workbench stored 28 of them
- **THEN** the missing package is listed

### Requirement: Installed packages
A folder of installed packages SHALL be covered when the manifest next to it was analyzed: `package.json` for `node_modules`, and `composer.json` or `go.mod` for `vendor`. Manifests inside a covered folder MUST NOT be gaps. A `node_modules` folder that is not covered MUST be a gap, because it is not scanned.

#### Scenario: Covered
- **WHEN** `web/package.json` was analyzed and `web/node_modules` exists
- **THEN** the folder is skipped and is not a gap

#### Scenario: Committed without a manifest
- **WHEN** `tools/node_modules` has no `package.json` next to it
- **THEN** it is listed under "Not covered"

#### Scenario: Manifest that was not analyzed
- **WHEN** `vendor/libx/package.json` is in the scanned tree, no `composer.json` or `go.mod` is next to `vendor`, and the report does not have it
- **THEN** `vendor` is listed under "Not covered" with the number of manifests

### Requirement: Shown but not a gap
Skipped folders, files named with `--exclude`, manifests left out by `--ecosystem` and packages without a license SHALL be shown and MUST NOT be gaps.

#### Scenario: One build chosen by the user
- **WHEN** `analyze -e maven` leaves out a `package.json`
- **THEN** it is shown as skipped and is not a gap

#### Scenario: Excluded by the user
- **WHEN** a binary is named with `--exclude`
- **THEN** it is shown as skipped and is not a gap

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
