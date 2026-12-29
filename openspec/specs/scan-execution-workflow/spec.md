# scan-execution-workflow Specification

## Purpose
Start the Workbench knowledge-base scan and optional dependency analysis after a handler has prepared scan content, including identification reuse, waiting, one failed-file retry, cancellation handling, and the post-scan summary.

## Requirements

### Requirement: Single post-setup entry
`scan`, `scan-git`, `blind-scan`, and the first-party leg of `analyze` SHALL call `execute_scan_workflow` only after their own content preparation succeeds.

#### Scenario: Upload scan reaches execution
- **WHEN** `scan` finishes archive extraction
- **THEN** it calls `execute_scan_workflow` with the resolved scan code and collected durations

### Requirement: KB and dependency-analysis selection
The workflow SHALL run a KB scan by default. `--dependency-analysis-only` MUST skip the KB scan and run dependency analysis only. When both `--dependency-analysis-only` and `--run-dependency-analysis` are set, dependency-analysis-only mode MUST win. `--run-dependency-analysis` without the only flag MUST run both.

#### Scenario: Both dependency flags are set
- **WHEN** a scan command passes both dependency flags
- **THEN** the workflow starts dependency analysis only and does not start a KB scan

### Requirement: No-wait exit
When `--no-wait` is set, the workflow SHALL start the selected operation, print that it is not waiting, emit a summary with `show_summary` false, and return true. It MUST NOT poll for completion.

#### Scenario: KB scan requested without waiting
- **WHEN** a KB scan is started with `--no-wait`
- **THEN** the command returns success immediately and tells the user to use `show-results`

### Requirement: Identification reuse degrades safely
Before a KB scan, the workflow SHALL resolve `--reuse-any-identification`, `--reuse-my-identifications`, `--reuse-project-ids`, or `--reuse-scan-ids`. A lookup failure for a project or scan reuse source MUST log a warning and continue the scan with no reuse values. Conflicting reuse flags are resolved by the first match in that order.

#### Scenario: Reuse scan cannot be found
- **WHEN** `--reuse-scan-ids` names a scan that does not exist
- **THEN** the KB scan still starts with identification reuse unset

### Requirement: Failed KB retry
If a waited KB scan fails and the result is not a cancellation, the workflow SHALL retry once with failed files only. A second failure MUST be reported and MUST NOT raise solely because the retry failed. A cancelled result, including a failure payload whose text contains "cancel", MUST NOT be retried.

#### Scenario: First KB attempt fails
- **WHEN** the waited KB scan status is failed and its message is not a cancellation
- **THEN** the workflow starts one `scan_failed_files` retry and waits again

#### Scenario: User cancelled the scan
- **WHEN** the KB result status is `CANCELLED` or its message contains "cancel"
- **THEN** the workflow does not start the failed-file retry

### Requirement: Unfinished scans are not a success
The workflow SHALL return false, after its summary, when a waited KB scan ended as failed or cancelled, when waiting for it raised an error, or when a dependency analysis run on its own failed. Its results are incomplete.

#### Scenario: Cancelled in Workbench
- **WHEN** someone cancels the KB scan in Workbench while the command waits
- **THEN** the output says the KB scan was cancelled and the command fails

### Requirement: Dependency analysis after KB
When dependency analysis was requested with a KB scan, a failed dependency analysis or an error while waiting for it MUST be reported as a warning and MUST NOT discard the completed KB result. The summary SHALL record whether dependency analysis completed.

#### Scenario: Dependency analysis wait fails after KB
- **WHEN** the KB scan finishes and the dependency-analysis wait raises
- **THEN** the workflow prints a warning, marks dependency analysis incomplete, and still prints the summary

### Requirement: Summary ownership
The workflow SHALL call `print_scan_summary` unless the caller passes `emit_summary=False`. `analyze` MUST suppress this summary because it prints a combined summary after importing dependency results.

#### Scenario: Analyze owns the summary
- **WHEN** `analyze` runs the first-party KB scan
- **THEN** `execute_scan_workflow` does not print the scan summary

### Requirement: Signature scan type
`scan`, `scan-git`, `blind-scan` and `analyze` SHALL accept `--signature-scan-type` with `file` or `project`. `file` MUST be the default and runs the classic file scan; `project` runs Workbench in projectscan mode. The type SHALL apply to uploaded, cloned and blind scans, and to the retry of failed files. `--use-projectscan` SHALL be accepted as another name for `project`, and MUST be rejected together with `file`.

#### Scenario: Default
- **WHEN** one of these commands runs without the option
- **THEN** Workbench runs a file scan

#### Scenario: Undeclared jar
- **WHEN** `analyze` runs without the option on a tree with an undeclared jar that the KB knows
- **THEN** the jar has a signature match in the scan

#### Scenario: Older name
- **WHEN** `scan --use-projectscan` is run
- **THEN** it behaves the same as `--signature-scan-type project`

#### Scenario: Contradicting options
- **WHEN** one of these commands is run with `--signature-scan-type file --use-projectscan`
- **THEN** validation raises `ValidationError` that names both options
