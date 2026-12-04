# Spec Delta

## MODIFIED Requirements

### Requirement: Read-only gate setup
`evaluate-gates` MUST follow `target-resolution-and-scan-reuse` with creation disabled, `preflight-and-status-waiting`, and `handler-errors-and-redaction`. Pre-flight MUST wait until KB scan and dependency analysis are idle. A pre-flight failure returns false, as required by the pre-flight capability, without running gate checks. The command MUST NOT write to Workbench unless `--request-approvals` is set.

#### Scenario: Existing scan is ready
- **WHEN** the scan exists and its pre-flight check completes
- **THEN** the command evaluates all four gates and does not create a project or scan

#### Scenario: Pre-flight wait fails
- **WHEN** the shared read pre-flight wait times out or raises an API or network error
- **THEN** the command returns false and does not evaluate pending files, policy, vulnerabilities, or component approvals

#### Scenario: No approval requests by default
- **WHEN** the command runs without `--request-approvals`
- **THEN** it does not request component approvals

### Requirement: Overall result and next steps
The handler SHALL return true only when all four gates pass. It MUST print a summary showing enabled gates as passed or failed and disabled gates as counts. It MUST request Workbench links once. A link lookup failure MUST be ignored. Next-step links MUST appear for pending files when that gate fails or its count is positive, and for policy or vulnerabilities only when that gate fails.

#### Scenario: Only pending files need action
- **WHEN** pending files exist, the policy, vulnerability and approvals gates pass, and links are available
- **THEN** next steps include the pending-files link and omit the policy, vulnerability and approval links

## ADDED Requirements

### Requirement: Approval next steps
When the approvals gate fails, next steps MUST link to the project's scan list if `not_requested` is among the failing statuses, naming `--request-approvals` when it was not set, and to the project's Components tab if `pending` or `rejected` is among them. Project links MUST be omitted when the scan's project id is unknown.

#### Scenario: Components without an approval request
- **WHEN** the approvals gate fails on `not_requested` and `--request-approvals` is not set
- **THEN** next steps link to the project's scan list and suggest re-running with `--request-approvals`

#### Scenario: Rejected components
- **WHEN** the approvals gate fails on `rejected`
- **THEN** next steps link to the project's Components tab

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
