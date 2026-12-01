# Spec Delta

## MODIFIED Requirements

### Requirement: Vulnerability gate
The command SHALL count vulnerabilities as `critical`, `high`, `medium`, `low`, or `other`, in that severity order. `--fail-on-vuln-severity` MUST fail the gate when any vulnerability at the named severity or higher has a count above zero. A missing, null or unrecognized severity MUST count as `other`, and `other` MUST NOT satisfy a severity threshold. Without the flag, any vulnerability count MUST leave the gate passing. An API/network error MUST fail the gate only when the severity flag is set. When vulnerabilities are counted, the command SHALL print the per-severity breakdown whether the gate passes or fails. A failing gate SHALL print how many vulnerabilities are at or above the threshold, by severity, and the summary SHALL show the counted and VEX-suppressed totals.

By default, a vulnerability whose scan-level VEX state (`vuln_exp_status`, compared lower-cased and trimmed) is `not_affected`, `false_positive`, `resolved`, `resolved_with_pedigree` or `fixed` MUST NOT be counted. Any other state, including `exploitable` whatever its response, or no VEX, MUST be counted. The command SHALL report how many vulnerabilities VEX suppressed, by state. With `--ignore-vex`, VEX MUST NOT change the counts.

#### Scenario: High threshold
- **WHEN** a critical vulnerability exists and the threshold is `high`
- **THEN** the vulnerability gate fails

#### Scenario: Below threshold
- **WHEN** only low vulnerabilities exist and the threshold is `high`
- **THEN** the vulnerability gate passes

#### Scenario: Unscored vulnerability
- **WHEN** a vulnerability row has a null severity
- **THEN** it counts as `other` and the command does not fail with an error

#### Scenario: VEX not_affected suppresses a critical
- **WHEN** the only critical vulnerability has VEX state `not_affected` and the threshold is `high`
- **THEN** the vulnerability gate passes and the output reports one vulnerability suppressed by VEX

#### Scenario: Exploitable is still counted
- **WHEN** a critical vulnerability has VEX state `exploitable` with response `will_not_fix` and the threshold is `high`
- **THEN** the vulnerability gate fails

#### Scenario: Opting out with --ignore-vex
- **WHEN** the only critical vulnerability has VEX state `resolved`, the threshold is `high`, and `--ignore-vex` is set
- **THEN** the vulnerability gate fails

#### Scenario: Workbench returns no VEX fields
- **WHEN** no row has `vuln_exp_status`
- **THEN** every row is counted
