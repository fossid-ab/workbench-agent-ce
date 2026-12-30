# gate-vulnerabilities Specification

## Purpose
Count vulnerabilities by severity, leave out those that VEX settles, and compare the rest with a threshold. This is the collaboration surface for `services/gates/vulnerabilities.py`.

## Requirements

### Requirement: Vulnerability counts
The command SHALL count vulnerabilities as `critical`, `high`, `medium`, `low`, or `other`, in that severity order. A missing, null or unrecognized severity MUST count as `other`. The summary SHALL give the components with vulnerabilities by their worst severity, and the number of CVEs VEX suppressed.

#### Scenario: Unscored vulnerability
- **WHEN** a vulnerability row has a null severity
- **THEN** it counts as `other` and the command does not fail with an error

### Requirement: Vulnerability threshold
`--fail-on-vuln-severity` MUST fail the gate when any vulnerability at the named severity or higher has a count above zero. `other` MUST NOT satisfy a severity threshold. Without the flag, any vulnerability count MUST leave the gate passing. An API/network error MUST fail the gate only when the severity flag is set.

#### Scenario: High threshold
- **WHEN** a critical vulnerability exists and the threshold is `high`
- **THEN** the vulnerability gate fails

#### Scenario: Below threshold
- **WHEN** only low vulnerabilities exist and the threshold is `high`
- **THEN** the vulnerability gate passes

### Requirement: VEX suppression
By default, a vulnerability whose scan-level VEX state (`vuln_exp_status`, compared lower-cased and trimmed) is `not_affected`, `false_positive`, `resolved`, `resolved_with_pedigree` or `fixed` MUST NOT be counted. Any other state, including `exploitable` whatever its response, or no VEX, MUST be counted. The command SHALL report how many vulnerabilities VEX suppressed, by state. With `--ignore-vex`, VEX MUST NOT change the counts.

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

### Requirement: Vulnerability entry and risk
The gate entry SHALL count components by their worst counted severity, and give how many CVEs were counted and how many VEX suppressed. A finding's risk MUST be its severity, with `other` as `info`.

#### Scenario: Component with two severities
- **WHEN** one component has a critical and a medium counted CVE and another has two high ones
- **THEN** the vulnerability gate's breakdown is 1 critical and 1 high component, and its entry gives 4 counted CVEs

### Requirement: Vulnerability findings by severity
The builder SHALL produce one `vulnerability` finding per severity at or above `--fail-on-vuln-severity`, titled "Components with <Severity> Severity Vulnerabilities", listing the components whose highest counted CVE has that severity, each once, with its CVEs in the details. Vulnerability findings MUST have a null location and link to the scan's security review page.

#### Scenario: Two CVEs in one component
- **WHEN** a component has a critical and a medium counted vulnerability
- **THEN** it is listed only in the critical finding, with both CVEs

#### Scenario: Below the vulnerability threshold
- **WHEN** a component's highest counted CVE is `medium` and `--fail-on-vuln-severity high` is set
- **THEN** the component is in the gate's breakdown and in no finding

### Requirement: VEX in findings
A CVE the vulnerability gate does not count because of its VEX state MUST NOT place a component in a severity group or make a finding. Each severity finding SHALL state how many CVEs of that severity VEX suppressed. Suppressed CVEs of other severities SHALL be counted in the gate entry only. With `--ignore-vex`, VEX MUST NOT change findings.

#### Scenario: Suppressed CVEs
- **WHEN** one component has a counted critical CVE, 54 critical CVEs elsewhere have VEX state `not_affected`, and `--fail-on-vuln-severity` is set
- **THEN** the critical finding lists one component and its `message` says "54 Critical CVEs are suppressed by VEX"

#### Scenario: Everything suppressed
- **WHEN** every CVE is suppressed by VEX
- **THEN** there is no vulnerability finding, the gate's summary is empty, and its entry gives the suppressed count

### Requirement: Vulnerability scores
Each CVE in a vulnerability finding SHALL carry its CVSS base score, CVSS version, vector, EPSS score and whether it is in CISA's KEV catalog, as Workbench reports them, with null or empty for unknown values. Each component and each severity group SHALL carry the highest base score among its counted CVEs; suppressed CVEs MUST NOT raise it.

#### Scenario: Suppressed CVE scores higher
- **WHEN** a group's counted CVEs score at most 9.8 and a VEX-suppressed CVE of the same severity scores 10
- **THEN** the group's `max_base_score` is 9.8

### Requirement: Dependency list only for failing gates
The dependency list SHALL be fetched for vulnerabilities only in `detailed` mode when that gate fails. If it cannot be fetched, the command MUST warn and report the findings without parts.

#### Scenario: Dependencies cannot be listed
- **WHEN** the vulnerabilities gate fails and the dependency list returns an error
- **THEN** its findings are reported with empty `parts` and the command prints a warning

### Requirement: Vulnerability messages
The gate's summary SHALL be `5 components have vulnerabilities: 2 critical, 3 high.`, leaving out severities with no components. A finding's summary SHALL be `2 components have critical vulnerabilities: <names>.`

#### Scenario: Two components
- **WHEN** lib 1.0 and foo 2.3 are worst rated critical and `--fail-on-vuln-severity critical` is set
- **THEN** the finding's summary is `2 components have critical vulnerabilities: foo 2.3 and lib 1.0.`

### Requirement: Complete vulnerability list
When Workbench returns fewer vulnerabilities than it counts for the scan, after every retry, the vulnerability gate MUST be treated as one that could not be read: it MUST NOT pass when `--fail-on-vuln-severity` is given, whatever the severities it did return.

#### Scenario: Vulnerabilities missing from the list
- **WHEN** Workbench counts 3 vulnerabilities but returns only one, of low severity, and `--fail-on-vuln-severity high` is given
- **THEN** the gate fails as could not be checked, and the output says that 1 of 3 vulnerabilities were returned
