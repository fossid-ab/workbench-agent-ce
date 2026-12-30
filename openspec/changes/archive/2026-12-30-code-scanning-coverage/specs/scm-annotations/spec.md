# Spec Delta

## ADDED Requirements

### Requirement: SARIF results for dependency parts
SARIF SHALL have one result per part of a finding, at the part's location and with the part's id as fingerprint, beside those of findings with a location. Parts MUST count towards the limit on results.

#### Scenario: Two vulnerable dependencies
- **WHEN** a high severity finding has two parts
- **THEN** the SARIF has two results with rule `vulnerability/high`, each at its manifest

### Requirement: SARIF security severity
Vulnerability rules in SARIF SHALL have the `security` tag and a `security-severity` in GitHub's range for their severity. Other rules MUST NOT have either.

#### Scenario: High vulnerabilities and pending files
- **WHEN** the SARIF has the rules `vulnerability/high` and `pending-identification/file`
- **THEN** only `vulnerability/high` has a `security-severity`, between 7 and 9
