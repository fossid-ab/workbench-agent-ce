# download-reports-command Specification

## Purpose
Generate and download one or more scan or project reports, continuing past individual report failures. This is the collaboration surface for `handlers/download_reports.py`.

## Requirements

### Requirement: Shared report behavior
`download-reports` MUST follow `target-resolution-and-scan-reuse`, `preflight-and-status-waiting` for scan scope, `report-validation-and-results`, and `handler-errors-and-redaction`. Report type catalogs remain API definitions and are not restated here. Scan-scoped pre-flight MUST complete successfully before any report is generated.

#### Scenario: Scan report
- **WHEN** the scope is `scan` and the scan exists
- **THEN** the command resolves both targets without creating them, waits for scan completion, and downloads the resolved report types

#### Scenario: Scan-scoped pre-flight does not complete
- **WHEN** the shared read pre-flight wait times out or raises an API or network error
- **THEN** the command does not generate or download reports

### Requirement: Output directory
The command SHALL create `--report-save-path` when it does not exist. Creation failure MUST propagate as a filesystem error.

#### Scenario: Missing output directory
- **WHEN** the save path does not exist and can be created
- **THEN** the directory exists before the first report is requested

### Requirement: Scope resolution
Scan scope SHALL require both project and scan lookup. Project scope MUST resolve the project only, with `scan_required=False`, and MUST NOT run the scan pre-flight check.

#### Scenario: Project report
- **WHEN** the scope is `project`
- **THEN** no scan code is required and no scan idle check runs

### Requirement: Per-report isolation
Reports SHALL be requested sequentially in sorted type order. The command MUST pass selection type, selection view, disclaimer, and `include_vex` only when those options are set, except `include_vex` which is always forwarded. Notice and asynchronous report types MUST print that generation is being awaited. Timeout, API, network, filesystem, validation, and unexpected errors for one report MUST be counted and MUST NOT stop the remaining reports.

#### Scenario: One report times out
- **WHEN** the first report raises `ProcessTimeoutError` and a later report downloads
- **THEN** the command continues, counts both outcomes, and still attempts the later report

### Requirement: Partial success
The handler SHALL return true when `success_count` is greater than zero, even if other reports failed. It MUST return false when every report fails. The report summary MUST include failed type names.

#### Scenario: All reports fail
- **WHEN** every requested report raises
- **THEN** the handler returns false and the summary lists every failed type

### Requirement: Report types removed in newer Workbench
On Workbench 2026.3.0 or later, `file-notices` SHALL NOT be requested. `--report-type ALL` MUST leave it out with a warning, and an explicit `file-notices` MUST be dropped with a warning instead of failing validation; the other requested types still run. Requesting `file-notices` for project scope MUST still fail with the scope error. When the server version is unknown, `file-notices` is requested as before.

#### Scenario: Explicit file-notices on 2026.3.0
- **WHEN** `--report-type file-notices,html` is used against Workbench 2026.3.0
- **THEN** a warning names `file-notices`, only `html` is generated, and `file-notices` is not counted as a failure

#### Scenario: Nothing left to download
- **WHEN** every requested type is removed in the connected Workbench version
- **THEN** the command prints that there is nothing to download, does not resolve the target, and succeeds

### Requirement: SPDX without file information
`--spdx-omit-file-info` SHALL leave file-level information out of `spdx` reports and MUST NOT affect other report types. Without it, SPDX requests are unchanged. On Workbench older than 2026.3.0, which ignores the option and still writes file-level data, the `spdx` report MUST fail with a validation error; the other reports still run.

#### Scenario: SPDX without file information on older Workbench
- **WHEN** `--report-type spdx,xlsx --spdx-omit-file-info` is used against Workbench 2026.2.1
- **THEN** the `spdx` report fails with a message naming Workbench 2026.3.0, and `xlsx` is still downloaded

### Requirement: CycloneDX specification version
`--cyclonedx-version` SHALL accept only `1.5`, `1.6` and `1.7` and select the specification version of `cyclone_dx` reports. Without it, nothing is sent and the Workbench default (1.5) applies. On Workbench older than 2026.3.0, `1.6` and `1.7` MUST fail the `cyclone_dx` report with a validation error, and `1.5` MUST be accepted without being sent.

#### Scenario: CycloneDX 1.7 on 2026.3.0
- **WHEN** `--report-type cyclone_dx --cyclonedx-version 1.7` is used against Workbench 2026.3.0
- **THEN** the report is requested as CycloneDX 1.7

#### Scenario: CycloneDX 1.5 on older Workbench
- **WHEN** `--cyclonedx-version 1.5` is used against Workbench 2026.2.1
- **THEN** the CycloneDX report is generated without sending the version

### Requirement: XLSX and HTML report options
`--xlsx-include-dependency-details` SHALL add the dependency path column to `xlsx` reports. `--xlsx-abbreviated` and `--html-abbreviated` SHALL request the abbreviated report, without file paths, for `xlsx` and `html` respectively. Each option MUST be forwarded only when set and only for its report type.

#### Scenario: Abbreviated scan report
- **WHEN** `--report-type xlsx,html --xlsx-abbreviated` is used for a scan
- **THEN** the `xlsx` report is requested abbreviated and the `html` report is requested in full

### Requirement: CycloneDX reports are JSON and components-only
The command SHALL generate `cyclone_dx` reports as JSON and MUST NOT send Workbench's `content_type` or `based_on` options: Workbench's CycloneDX XML is not valid CycloneDX XML, and CycloneDX reports describe components only.

#### Scenario: CycloneDX report
- **WHEN** `--report-type cyclone_dx` is used
- **THEN** the request carries neither `content_type` nor `based_on` and the report is saved with the `.json` extension

### Requirement: Omitting VEX data
VEX data SHALL be included by default. `--omit-vex`, and its alias `--no-include-vex`, SHALL leave VEX data out of the reports that support it. `--include-vex` MUST still be accepted for backwards compatibility and MUST NOT be shown in help.

#### Scenario: Omit VEX
- **WHEN** `--report-type cyclone_dx --omit-vex` is used
- **THEN** the report is requested with `include_vex` set to false

#### Scenario: Legacy include flag
- **WHEN** `--include-vex` is used
- **THEN** the command runs with VEX included, as by default
