## MODIFIED Requirements

### Requirement: Import wait and result
The command SHALL wait on report-import status with `scan_number_of_tries` and a 3-second interval. Timeout and process errors MUST propagate. Other wait exceptions MUST raise `WorkbenchAgentError`. An import that Workbench reports as failed or cancelled MUST raise `ProcessError` with the reason that Workbench gives. The handler MUST return true only after the wait completes and then print the import summary.

#### Scenario: Workbench cannot import the file
- **WHEN** the wait ends with status `FAILED`
- **THEN** the command raises `ProcessError` and does not print a success summary

#### Scenario: Import completes
- **WHEN** the report-import wait returns successfully
- **THEN** the handler prints the import summary and returns true
