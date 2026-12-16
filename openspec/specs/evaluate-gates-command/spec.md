# evaluate-gates-command Specification

## Purpose
Evaluate pending-file, license-policy, vulnerability, and component-approval gates for an existing scan and return whether all gates passed. This is the collaboration surface for `handlers/evaluate_gates.py`.

## Requirements

### Requirement: Read-only gate setup
`evaluate-gates` MUST follow `target-resolution-and-scan-reuse` with creation disabled, `preflight-and-status-waiting`, and `handler-errors-and-redaction`. Pre-flight MUST wait until KB scan and dependency analysis are idle. A pre-flight failure returns false, as required by the pre-flight capability, without running gate checks. The command MUST NOT write to Workbench unless `--request-approvals` is set.

#### Scenario: Existing scan is ready
- **WHEN** the scan exists and its pre-flight check completes
- **THEN** the command evaluates all four gates and does not create a project or scan

#### Scenario: Pre-flight wait fails
- **WHEN** the shared read pre-flight wait times out, raises an API or network error, or finds that the KB scan or dependency analysis failed or was cancelled
- **THEN** the command returns false and does not evaluate pending files, policy, vulnerabilities, or component approvals

#### Scenario: No approval requests by default
- **WHEN** the command runs without `--request-approvals`
- **THEN** it does not request component approvals

### Requirement: Pending-file gate
The command SHALL count pending identification files. With `--fail-on-pending`, a count above zero or an API/network error MUST fail the gate. Without that flag, pending files or a check error MUST keep the gate passing while still reporting the count or error.

#### Scenario: Pending files fail the build
- **WHEN** pending files exist and `--fail-on-pending` is set
- **THEN** the pending gate fails and the overall result is false

#### Scenario: Pending files are informational
- **WHEN** pending files exist and `--fail-on-pending` is absent
- **THEN** the pending gate passes and the summary still shows the count

### Requirement: Policy gate
The command SHALL read `policy_warnings_total` from either the nested `data` object or the top-level payload, falling back to `total`. Non-dictionary payloads count as zero. With `--fail-on-policy`, a positive count or an API/network error MUST fail the gate. Without that flag, warnings or check errors MUST keep the gate passing.

#### Scenario: Policy warnings fail the build
- **WHEN** the warning count is positive and `--fail-on-policy` is set
- **THEN** the policy gate fails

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

### Requirement: Overall result and next steps
The handler SHALL return true only when all four gates pass. It MUST print a summary showing enabled gates as passed or failed and disabled gates as counts. It MUST request Workbench links once. A link lookup failure MUST be ignored. Next-step links MUST appear for pending files when that gate fails or its count is positive, and for policy or vulnerabilities only when that gate fails.

#### Scenario: Only pending files need action
- **WHEN** pending files exist, the policy, vulnerability and approvals gates pass, and links are available
- **THEN** next steps include the pending-files link and omit the policy, vulnerability and approval links

### Requirement: Component approvals gate
The command SHALL read the project approval status of the scan's components: its identified components and its dependencies included in reports. Components only other scans of the project contain MUST NOT be counted. A missing status MUST count as `not_requested`. The command SHALL print the count for `approved`, `pending`, `rejected` and `not_requested`. A scan component missing from the project's component list MUST NOT be counted, and the command SHALL warn how many there are.

#### Scenario: Informational by default
- **WHEN** the scan has rejected components and `--fail-on-approval-status` is not set
- **THEN** the approvals gate passes and the output shows the count for each status

#### Scenario: Other scans' components
- **WHEN** a rejected component belongs only to another scan of the same project and `--fail-on-approval-status rejected` is set
- **THEN** the approvals gate passes

### Requirement: Approval status threshold
`--fail-on-approval-status` SHALL take a comma-separated list of `pending`, `rejected` and `not_requested`; any other value, including `approved`, MUST be a usage error. The approvals gate MUST fail when any component of the scan has a listed status, and SHALL list up to 20 such components with their status, approver and comment when known. Without the flag the gate MUST pass.

#### Scenario: Failing status
- **WHEN** a component of the scan is `rejected` and `--fail-on-approval-status pending,rejected` is set
- **THEN** the approvals gate fails, the overall result is false, and the component is listed

#### Scenario: Approved is not a gate status
- **WHEN** `--fail-on-approval-status approved` is given
- **THEN** the command exits with a usage error

### Requirement: Requesting approvals
With `--request-approvals`, the command SHALL request project approval for the scan's components that have none before it reads their statuses. A failed request MUST NOT stop the gate; the command SHALL warn and read the statuses as they are. Without the flag, the command SHALL note how many components have no approval request and name `--request-approvals`.

#### Scenario: Requesting approvals first
- **WHEN** `--request-approvals` is set
- **THEN** the command requests approvals for the scan before it reads the approval statuses

#### Scenario: Request fails
- **WHEN** `--request-approvals` is set and the request returns an API error
- **THEN** the command warns and still evaluates the approvals gate

### Requirement: Approvals gate availability and errors
The approvals gate requires Workbench 2026.3.0 or later. On an older server it MUST NOT call Workbench for approvals, SHALL print that the gate is not supported, and MUST fail only when `--fail-on-approval-status` is set. An API or network error reading approvals MUST fail the gate only when that flag is set, and the summary MUST show the check as failed, not as passing.

#### Scenario: Workbench before 2026.3.0
- **WHEN** the server is older than 2026.3.0 and `--fail-on-approval-status` is set
- **THEN** the approvals gate fails with a notice that it is not supported

#### Scenario: Approvals cannot be read
- **WHEN** reading approvals returns a permission error and `--fail-on-approval-status` is not set
- **THEN** the approvals gate passes and the summary shows the check as failed

### Requirement: Approval next steps
When the approvals gate fails, next steps MUST link to the project's scan list if `not_requested` is among the failing statuses, naming `--request-approvals` when it was not set, and to the project's Components tab if `pending` or `rejected` is among them. Project links MUST be omitted when the scan's project id is unknown.

#### Scenario: Components without an approval request
- **WHEN** the approvals gate fails on `not_requested` and `--request-approvals` is not set
- **THEN** next steps link to the project's scan list and suggest re-running with `--request-approvals`

#### Scenario: Rejected components
- **WHEN** the approvals gate fails on `rejected`
- **THEN** next steps link to the project's Components tab

### Requirement: Gate results output
With `--annotate json`, the command SHALL write the gate results JSON defined by `gate-results` after the gate summary and next steps, whether the gates pass or fail. A pre-flight failure MUST NOT write gate results. Without `--annotate`, the command MUST NOT build gate results or make Workbench calls for them. Gate results, console gate output and the return value MUST be the same with or without the option.

#### Scenario: Gates fail and results are saved
- **WHEN** a file is pending, `--fail-on-pending` is set, and `--annotate json --annotation-file-path out.json` is given
- **THEN** the command returns false and writes `out.json`

#### Scenario: Pre-flight fails
- **WHEN** the pre-flight wait fails and `--annotate json` is given
- **THEN** the command returns false and writes no file

#### Scenario: No output option
- **WHEN** `--annotate` is not given
- **THEN** the command makes no Workbench calls beyond the gates' own and writes no file

### Requirement: Output never changes the gate result
Failing to write the gate results JSON MUST print a warning and MUST NOT change the command's return value.

#### Scenario: Unwritable results path
- **WHEN** the gates pass and `--annotate json --annotation-file-path` names a path that cannot be written
- **THEN** the command warns and returns true
