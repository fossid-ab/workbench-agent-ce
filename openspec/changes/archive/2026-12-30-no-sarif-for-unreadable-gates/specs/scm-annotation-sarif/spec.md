## ADDED Requirements

### Requirement: No SARIF for a gate that could not be read
When a gate whose `--fail-on-*` option is given could not be read, no SARIF file SHALL be written, because code scanning would take the missing findings as fixed. The command MUST say so and name the gate. Everything else that the annotator shows MUST stay the same, as MUST the return value.

#### Scenario: Workbench does not answer
- **WHEN** reading the pending files returns an error, and `--annotate github --annotation-mode detailed --fail-on-pending` is given
- **THEN** no SARIF is written, the output names pending files, and the workflow command for the gate is still printed

#### Scenario: Gate that cannot fail the job
- **WHEN** reading policy warnings returns an error, `--fail-on-policy` is not given, and a file is pending with `--fail-on-pending`
- **THEN** the SARIF is written with the pending file
