## MODIFIED Requirements

### Requirement: New scans skip idle checks
Write commands SHALL skip pre-flight waiting when `scan_is_new` is true. A newly created scan is treated as idle since no operations have been performed on that scan.

#### Scenario: First upload to a new scan
- **WHEN** `scan`, `scan-git`, `blind-scan`, `analyze`, `import-sbom`, or `import-da` creates the scan
- **THEN** it does not check for running operations

### Requirement: Existing scans wait for relevant operations
An existing scan SHALL be checked before the command continues. If a relevant operation is active, CE MUST wait using `scan_number_of_tries` and `scan_wait_time`. A status check that cannot be queried MUST be logged and skipped rather than failing the command. An operation that is still active after the wait MUST raise `ProcessTimeoutError` before the command changes the scan.

#### Scenario: Scan Operations (KB, Dependency Analysis) still running
- **WHEN** `scan` reuses a scan whose KB scan or Dependency Analysis is active
- **THEN** the command waits for that scan to finish before clearing or uploading content

#### Scenario: Operation does not end
- **WHEN** an operation is still active when the wait limit is reached
- **THEN** the command fails with `ProcessTimeoutError`, and nothing is removed, uploaded or started

#### Scenario: Status endpoint is unavailable
- **WHEN** a pre-flight status call raises an exception
- **THEN** that individual check is skipped and the command continues to the next check
