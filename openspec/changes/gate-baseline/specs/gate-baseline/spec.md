# Spec Delta

## ADDED Requirements

### Requirement: Baseline scan option
`--baseline-scan NAME` SHALL name a scan in the project of the evaluated scan. With it, a gate whose `--fail-on-*` option is given SHALL fail only for problems that the baseline scan does not have. It MUST NOT need `--annotate`, and MUST NOT change what a `--fail-on-*` option covers. Without the option nothing changes.

#### Scenario: Only known problems
- **WHEN** both scans have the same two policy warnings, and `--fail-on-policy --baseline-scan main` is given
- **THEN** the policy gate passes and its summary says that two are already in the baseline

#### Scenario: One new problem
- **WHEN** the scan has a third policy warning
- **THEN** the policy gate fails, and `detailed` mode has one finding, for that warning

### Requirement: Known pending files
A pending file SHALL be known when the same path is pending in the baseline scan with the same component, version and matched file as its top match. How much of the file matches MUST NOT make it new.

#### Scenario: Comment added to a pending file
- **WHEN** a file pending in both scans has the same top match, at 100% in one and 98% in the other
- **THEN** it is known

#### Scenario: Other code in a pending file
- **WHEN** a file pending in both scans now matches another component
- **THEN** it is new

### Requirement: Known policy warnings
A policy warning SHALL be known when the baseline scan has one for the same rule and the same file path, or for the same rule and dependency name.

#### Scenario: Other rule for the same file
- **WHEN** a file with a warning in the baseline triggers another rule in the scan
- **THEN** that warning is new

### Requirement: Known vulnerabilities
A vulnerability SHALL be known when the baseline scan has the same CVE for a component of the same name, whatever the version and the VEX state there.

#### Scenario: Upgrade that fixes some
- **WHEN** a dependency is upgraded to a version with six of the eight CVEs it had
- **THEN** none of the six is new, and the gate passes

### Requirement: Known approvals
A component in a status of `--fail-on-approval-status` SHALL be known when the baseline scan has the same component name and version.

#### Scenario: Upgraded component
- **WHEN** the scan has a newer version of a component, and that version has no approval request
- **THEN** it is new

### Requirement: No usable baseline
When the baseline scan does not exist, has not finished, failed, or could not be read for a gate, that gate SHALL cover the whole scan, and the command MUST warn and say why. A baseline MUST NOT make a gate pass that could not be read for the scan itself.

#### Scenario: First run
- **WHEN** no scan has the name given with `--baseline-scan`
- **THEN** the command warns, and every problem of the scan counts
