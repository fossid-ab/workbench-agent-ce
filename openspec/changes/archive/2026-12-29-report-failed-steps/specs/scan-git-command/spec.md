## MODIFIED Requirements

### Requirement: Server-side clone
`scan-git` SHALL clone through `download_git_and_wait` using `scan_number_of_tries` and a 3-second interval. The clone duration MUST be recorded as `git_clone`. Any clone failure, including a clone that ends as failed or cancelled in Workbench, MUST raise `WorkbenchAgentError` and MUST NOT continue to scan execution.

#### Scenario: Clone fails
- **WHEN** the Git clone raises
- **THEN** the command raises `WorkbenchAgentError` and does not remove content or start a scan
