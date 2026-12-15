# Spec Delta

## ADDED Requirements

### Requirement: Gate results output
With `--gate-result-save-path PATH`, the command SHALL write the gate results JSON defined by `gate-results` to PATH after the gate summary and next steps, whether the gates pass or fail. A pre-flight failure MUST NOT write gate results. Without `--gate-result-save-path`, the command MUST NOT build gate results or make Workbench calls for them. Gate results, console gate output and the return value MUST be the same with or without the option.

#### Scenario: Gates fail and results are saved
- **WHEN** a file is pending, `--fail-on-pending` is set, and `--gate-result-save-path out.json` is given
- **THEN** the command returns false and writes `out.json`

#### Scenario: Pre-flight fails
- **WHEN** the pre-flight wait fails and `--gate-result-save-path out.json` is given
- **THEN** the command returns false and writes no file

#### Scenario: No output option
- **WHEN** `--gate-result-save-path` is not given
- **THEN** the command makes no Workbench calls beyond the gates' own and writes no file

### Requirement: Output never changes the gate result
Failing to write the gate results JSON MUST print a warning naming the path and MUST NOT change the command's return value.

#### Scenario: Unwritable results path
- **WHEN** the gates pass and `--gate-result-save-path` names a path that cannot be written
- **THEN** the command warns and returns true
