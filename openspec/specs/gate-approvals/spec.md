# gate-approvals Specification

## Purpose
Check whether the components of a scan are approved for use in the project, and request approval when asked. This is the collaboration surface for `services/gates/approvals.py`.

## Requirements

### Requirement: Component approvals gate
The command SHALL read the project approval status of the scan's components: its identified components and its dependencies included in reports. Components only other scans of the project contain MUST NOT be counted. A missing status MUST count as `not_requested`. The command SHALL print the count for `approved`, `pending`, `rejected` and `not_requested`. A scan component missing from the project's component list MUST NOT be counted, and the command SHALL warn how many there are.

#### Scenario: Informational by default
- **WHEN** the scan has rejected components and `--fail-on-approval-status` is not set
- **THEN** the approvals gate passes and the output shows the count for each status

#### Scenario: Other scans' components
- **WHEN** a rejected component belongs only to another scan of the same project and `--fail-on-approval-status rejected` is set
- **THEN** the approvals gate passes

### Requirement: Approval status threshold
`--fail-on-approval-status` SHALL take a comma-separated list of `pending`, `rejected` and `not_requested`; any other value, including `approved`, MUST be a usage error. The approvals gate MUST fail when any component of the scan has a listed status, and what fails the job SHALL name each rejected component with its reason, and the components of each other listed status. Without the flag the gate MUST pass.

#### Scenario: Failing status
- **WHEN** a component of the scan is `rejected` and `--fail-on-approval-status pending,rejected` is set
- **THEN** the approvals gate fails, the overall result is false, and the component is named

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
When the approvals gate fails, Next Steps SHALL link to the project's Components tab when components wait for a decision, and to the project's scan list, where approval is requested, when components without an approval request fail the job. Without `--request-approvals`, the command SHALL note how many components have no approval request and name `--request-approvals`. Project links MUST be omitted when the scan's project id is unknown.

#### Scenario: Components without an approval request
- **WHEN** components have no approval request and `--request-approvals` is not set
- **THEN** the command notes how many and suggests re-running with `--request-approvals`

#### Scenario: Rejected components
- **WHEN** the approvals gate fails on `rejected`
- **THEN** Next Steps links to the project's Components tab

### Requirement: Approval entry and risk
The gate entry SHALL count the components in each status, including `approved` and `not_requested`. A finding MUST have risk `high` when `rejected` and `low` when `pending` or `not_requested`, and SHALL link to the project's Components tab, or for `not_requested` to the project's scan list, where approval is requested.

#### Scenario: Every approval status
- **WHEN** 8 components are approved, 4 pending and 1 not requested, without `--fail-on-approval-status`
- **THEN** the approvals gate's summary gives all three counts

### Requirement: Approval findings by status
For the statuses in `--fail-on-approval-status`, the builder SHALL produce one `component_approval` finding per `rejected` component, and one per other status that any component has, listing its components. Approver and comment SHALL be in the details. `approved` components MUST NOT produce a finding. Approval findings MUST have a null location.

#### Scenario: Approved and unrequested components
- **WHEN** one scan component is `approved` and another `not_requested`, without `--fail-on-approval-status not_requested`
- **THEN** the results hold no `component_approval` finding

#### Scenario: Pending but not gated
- **WHEN** one component is `rejected` and another `pending`, with `--fail-on-approval-status rejected`
- **THEN** the results hold one finding, for the rejected component

#### Scenario: Two rejected and four pending
- **WHEN** 2 components are `rejected` and 4 `pending`, with `--fail-on-approval-status rejected,pending`
- **THEN** the results hold three findings: one for each rejected component and one listing the 4 pending ones

### Requirement: Approval messages
The gate's summary SHALL be `4 components are pending approval.` when all have one status, and otherwise `13 components: 1 rejected, 4 pending approval, 2 without an approval request, 6 approved.` Findings SHALL say `<component> is rejected for use in this project: "<reason>".` with the action `Remove or replace it.`; `4 components are pending approval: <names>.`; and `2 components have no approval request: <names>.` with the action `Request approval in Workbench.`

#### Scenario: Rejected without a reason
- **WHEN** openssl 1.1.1 is rejected without a comment
- **THEN** its summary is `openssl 1.1.1 is rejected for use in this project.` and its action is `Remove or replace it.`

### Requirement: Message when approvals are not supported
On a Workbench version without approvals, the gate SHALL say `This Workbench version cannot check component approvals.` and, when `--fail-on-approval-status` was given, have the action `Upgrade Workbench, or remove --fail-on-approval-status.`

#### Scenario: Option given on an older Workbench
- **WHEN** Workbench is older than 2026.3.0 and `--fail-on-approval-status rejected` is given
- **THEN** the gate's action is `Upgrade Workbench, or remove --fail-on-approval-status.`

### Requirement: Complete component list
When a component of the scan is missing from the project's component list, and Workbench returned fewer components than it counts after every retry, the approvals gate MUST be treated as one that could not be read. A component missing from a complete list is only warned about.

#### Scenario: Components missing from an incomplete list
- **WHEN** the scan has two components, Workbench counts two in the project but returns only one, and `--fail-on-approval-status rejected` is given
- **THEN** the gate fails as could not be checked
