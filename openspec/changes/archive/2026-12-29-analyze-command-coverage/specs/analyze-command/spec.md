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

### Requirement: Fallback for a failed build
When a Maven or Gradle build failed, `analyze` SHALL import what the manifests say, warn with the cause, and list the failure as a gap. With `--no-buildless-fallback` it MUST raise `ProcessError` instead, for every build that failed. `--no-buildless-fallback` MUST be rejected with `--buildless`.

#### Scenario: Build tool is missing
- **WHEN** `mvn` was not found and the project has a `pom.xml` with dependencies
- **THEN** the dependencies from the manifests are imported, the source is scanned, and a gap names the cause

#### Scenario: Fallback turned off
- **WHEN** `mvn` was not found and `--no-buildless-fallback` is passed
- **THEN** `analyze` fails, nothing is uploaded or imported, and the message names the cause and the option

#### Scenario: Older Toolbox
- **WHEN** Maven failed with a Toolbox older than 1.8.14
- **THEN** `analyze` runs a manifest scan and imports its result

### Requirement: Failed dependency analysis
`analyze` SHALL raise `ProcessError` when a build tool other than Maven or Gradle failed, when the fallback has no packages, when Toolbox timed out, or when the ecosystem judges the report incomplete. It MUST do so before a project or scan is created or changed, and MUST give the cause and the next step.

#### Scenario: Nothing to fall back to
- **WHEN** Gradle failed and its manifests name no dependencies
- **THEN** `analyze` fails and the results of an earlier run stay in Workbench

### Requirement: Coverage report
`analyze` SHALL end every run with a coverage report, whether or not `--show-summary` is set. It MUST list each known gap with its cause, and name the folders that were skipped and why. Gaps MUST NOT change the exit code. Without gaps it MUST say that there are no known gaps, and MUST NOT call the result complete.

#### Scenario: Gaps found
- **WHEN** Toolbox reports an error for one manifest and one dependency was not resolved
- **THEN** both are listed with their cause

#### Scenario: No gaps
- **WHEN** nothing is missing
- **THEN** the report ends with `No known gaps.`

#### Scenario: Older Toolbox
- **WHEN** Maven was detected without `-e`, Toolbox is older than 1.8.14, and the tree has `web/package.json`
- **THEN** the report has a gap that names the file and the Toolbox version that is needed

### Requirement: Known gaps
These SHALL be gaps: manifests and installed packages that `analyze-languages` and `analyze-javascript` name as not analyzed, manifests outside the build that could not be checked, a build that failed or was not run, a dependency that could not be resolved, a failed KB request, and any other issue that Toolbox marks as an error. When Toolbox reports no issues list, that MUST be a gap too. Failed KB requests MUST be one entry with the count and the error.

#### Scenario: Knowledge Base refuses the login
- **WHEN** 46 KB requests failed with 401
- **THEN** the report has one gap that names the count, the error, Toolbox's access to dependency data, and that a saved Toolbox login is used before the token in `fossid.conf`

#### Scenario: Second build fails
- **WHEN** Maven succeeds and the Gradle build next to it fails
- **THEN** the run continues, and a gap says that the Gradle manifests were read instead and why

#### Scenario: Unknown error
- **WHEN** the report has an error of a kind that CE does not know
- **THEN** it is listed with Toolbox's own message

### Requirement: Shown but not a gap
Skipped folders, broken archives, and the manifests that Toolbox says `--ecosystem` left out SHALL be shown and MUST NOT be gaps.

#### Scenario: One build chosen by the user
- **WHEN** `analyze -e maven` leaves out a `package.json`
- **THEN** it is shown as skipped and is not a gap

#### Scenario: Excluded by the user
- **WHEN** a folder is named with `--exclude`
- **THEN** it is shown as skipped and is not a gap

## MODIFIED Requirements

### Requirement: Shared analyze behavior
`analyze` MUST follow `target-resolution-and-scan-reuse`, `preflight-and-status-waiting`, `upload-and-temporary-data`, `toolbox-runtime`, `toolbox-dependency-analysis`, `analyze-ecosystems-and-first-party`, `analyze-languages`, `scan-execution-workflow`, and `handler-errors-and-redaction`. When `--blind-scan` is set it MUST also follow `toolbox-hash-generation`. Upload reuse rules apply because the first-party KB leg uses an upload scan.

#### Scenario: Full analysis
- **WHEN** `analyze` has a build or manifests and first-party files
- **THEN** it runs Toolbox, resolves one scan, scans first-party code, imports the dependency report, and prints one combined summary and the coverage report
