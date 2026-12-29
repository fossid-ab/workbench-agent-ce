# Spec Delta

## ADDED Requirements

### Requirement: Nested archives
Archives inside the upload SHALL be extracted by default. `--disable-recursive-extraction` SHALL leave them closed, and `--no-recursively-extract-archives` MUST be accepted as another name for it.

#### Scenario: Nested archives are left closed
- **WHEN** `scan --disable-recursive-extraction` is run
- **THEN** Workbench is asked not to extract archives inside the upload

## MODIFIED Requirements

### Requirement: Archive extraction gate
After upload, `scan` SHALL request archive extraction, following `--disable-recursive-extraction` and `--jar-file-extraction`. When extraction is triggered, it MUST wait with `scan_number_of_tries` and a 5-second interval. Status `FAILED` or `CANCELLED` MUST raise `ProcessError` and MUST NOT start the scan workflow. When extraction is not triggered, the command MUST continue.

#### Scenario: Extraction fails
- **WHEN** the extraction status is `FAILED`
- **THEN** `scan` raises `ProcessError` and does not call `execute_scan_workflow`

#### Scenario: Nothing to extract
- **WHEN** Workbench reports that extraction was not triggered
- **THEN** `scan` prints that there are no archives and starts the scan workflow

