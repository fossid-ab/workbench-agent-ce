## MODIFIED Requirements

### Requirement: Dependency report import
`analyze` SHALL upload `analyzer-result.json` and start an import-only dependency analysis. Upload or start failures MUST raise `WorkbenchAgentError`. `--no-wait` MUST return success without polling. Otherwise it MUST wait with `scan_number_of_tries` and a 3-second interval. Timeout and process errors MUST propagate. An import that Workbench reports as failed or cancelled MUST raise `ProcessError` with the reason that Workbench gives.

#### Scenario: Workbench cannot import the report
- **WHEN** the wait ends with status `FAILED`
- **THEN** `analyze` raises `ProcessError` and prints no summary

#### Scenario: Import requested without waiting
- **WHEN** the KB leg succeeds and `--no-wait` is set
- **THEN** the import starts, the command does not poll, and the combined summary says the import was not awaited
