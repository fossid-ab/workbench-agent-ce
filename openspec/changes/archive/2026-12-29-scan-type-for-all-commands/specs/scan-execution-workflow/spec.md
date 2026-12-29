## ADDED Requirements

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
