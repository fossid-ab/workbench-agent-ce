# Spec Delta

## ADDED Requirements

### Requirement: Import search option
`analyze` SHALL follow `analyze-import-search` by default when the project has Python or Go files. `--no-import-search` turns it off. With `--dependency-analysis-only` it MUST run only when `--import-search` is passed, because copied libraries cannot be recognized without a signature scan. It MUST NOT change the imported dependency report, the scan content, identifications or the exit code.

#### Scenario: Turned off
- **WHEN** `analyze --no-import-search` runs
- **THEN** Toolbox dependency analysis runs once and no imported libraries are reported

#### Scenario: Unexplained library found
- **WHEN** `analyze` finds a library that nothing explains
- **THEN** it is listed and the command still succeeds
