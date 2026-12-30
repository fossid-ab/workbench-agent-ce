# Spec Delta

## MODIFIED Requirements

### Requirement: Policy gate
The command SHALL read `policy_warnings_total` from either the nested `data` object or the top-level payload, falling back to `total`. A response without a count MUST be a failed read, never zero. With `--fail-on-policy`, a positive count or a failed read MUST fail the gate. Without that flag, warnings or failed reads MUST keep the gate passing.

#### Scenario: Policy warnings fail the build
- **WHEN** the warning count is positive and `--fail-on-policy` is set
- **THEN** the policy gate fails

#### Scenario: No count in the response
- **WHEN** Workbench answers without a policy warning count and `--fail-on-policy` is set
- **THEN** the policy gate fails and the summary shows the check as failed

### Requirement: Vulnerability gate
The command SHALL count vulnerabilities as `critical`, `high`, `medium`, `low`, or `other`, in that severity order. `--fail-on-vuln-severity` MUST fail the gate when any vulnerability at the named severity or higher has a count above zero. A missing, null or unrecognized severity MUST count as `other`, and `other` MUST NOT satisfy a severity threshold. Without the flag, any vulnerability count MUST leave the gate passing. An API/network error MUST fail the gate only when the severity flag is set. The summary SHALL give the components with vulnerabilities by their worst severity, and the number of CVEs VEX suppressed.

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

### Requirement: Overall result and next steps
The handler SHALL return true only when all four gates pass. The gates SHALL be read at once and reported in gate order. The command MUST print one block per gate, from the gate results: whether it fails the job, passes, could not be checked or is not supported, then the gate's summary, in the annotations' words. The block MUST NOT repeat what to do in Workbench, which Next Steps covers; a gate that could not be read or is not supported SHALL say what to do about it. A gate that could not be read MUST NOT show as passing or as nothing found. When a gate fails, the command SHALL then list what fails the job, up to 20 findings, and how many more there are; this MUST make no Workbench call beyond the gates' own unless `--annotation-mode detailed` is given.

The command SHALL then print one Next Steps section, after the gates and what fails the job, listing each Workbench page once, in gate order. When gates fail, it MUST list the pages of those gates and of what fails them. When none fails, it SHALL list the pages of gates that found something to do. With nothing to do, it MUST print no Next Steps. It MUST request Workbench links once, and a link lookup failure MUST be ignored.

#### Scenario: Only pending files need action
- **WHEN** pending files exist and fail the job, the policy, vulnerability and approvals gates pass, and links are available
- **THEN** Next Steps lists the pending files page and no other

#### Scenario: A gate that cannot be read
- **WHEN** reading pending files returns an API error and `--fail-on-pending` is not set
- **THEN** the gate passes and its block says it could not be checked, without a pass mark

#### Scenario: Gates read at once
- **WHEN** the command reads the gates
- **THEN** each gate's read starts without waiting for the others, and the blocks still come in gate order

### Requirement: Approval status threshold
`--fail-on-approval-status` SHALL take a comma-separated list of `pending`, `rejected` and `not_requested`; any other value, including `approved`, MUST be a usage error. The approvals gate MUST fail when any component of the scan has a listed status, and what fails the job SHALL name each rejected component with its reason, and the components of each other listed status. Without the flag the gate MUST pass.

#### Scenario: Failing status
- **WHEN** a component of the scan is `rejected` and `--fail-on-approval-status pending,rejected` is set
- **THEN** the approvals gate fails, the overall result is false, and the component is named

#### Scenario: Approved is not a gate status
- **WHEN** `--fail-on-approval-status approved` is given
- **THEN** the command exits with a usage error

### Requirement: Approval next steps
When the approvals gate fails, Next Steps SHALL link to the project's Components tab when components wait for a decision, and to the project's scan list, where approval is requested, when components without an approval request fail the job. Without `--request-approvals`, the command SHALL note how many components have no approval request and name `--request-approvals`. Project links MUST be omitted when the scan's project id is unknown.

#### Scenario: Components without an approval request
- **WHEN** components have no approval request and `--request-approvals` is not set
- **THEN** the command notes how many and suggests re-running with `--request-approvals`

#### Scenario: Rejected components
- **WHEN** the approvals gate fails on `rejected`
- **THEN** Next Steps links to the project's Components tab

### Requirement: Gate results output
With `--annotate json`, the command SHALL write the gate results JSON defined by `gate-results` after the console summary, whether the gates pass or fail. A pre-flight failure MUST NOT write gate results. The command SHALL build the gate results on every run, for the console, without Workbench calls beyond the gates' own; without `--annotate` it MUST NOT write them. The console summary and the return value MUST be the same with or without `--annotate` in `summary` mode.

#### Scenario: Gates fail and results are saved
- **WHEN** a file is pending, `--fail-on-pending` is set, and `--annotate json --annotation-file-path out.json` is given
- **THEN** the command returns false and writes `out.json`

#### Scenario: Pre-flight fails
- **WHEN** the pre-flight wait fails and `--annotate json` is given
- **THEN** the command returns false and writes no file

#### Scenario: No output option
- **WHEN** `--annotate` is not given
- **THEN** the command makes no Workbench calls beyond the gates' own and writes no file
