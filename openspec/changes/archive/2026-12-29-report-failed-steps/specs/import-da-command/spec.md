## MODIFIED Requirements

### Requirement: Import wait
The command SHALL wait with `scan_number_of_tries` and a 3-second interval. `ProcessTimeoutError` and `ProcessError` MUST propagate unchanged. Any other wait exception MUST raise `WorkbenchAgentError`. An import that Workbench reports as failed or cancelled MUST raise `ProcessError` with the reason that Workbench gives.

#### Scenario: Workbench cannot import the file
- **WHEN** the wait ends with status `FAILED`
- **THEN** the command raises `ProcessError` and does not print a success summary

#### Scenario: Import times out
- **WHEN** the dependency-analysis wait raises `ProcessTimeoutError`
- **THEN** that timeout propagates and the command does not print a success summary
