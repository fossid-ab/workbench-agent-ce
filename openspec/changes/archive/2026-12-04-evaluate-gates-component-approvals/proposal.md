# Proposal

## Why

Workbench 2026.3 reworked Component Approval: approvers review every component found across a project's scans and approve or reject it, and a component stays `pending` until they decide. A component nobody has requested approval for shows as `not_requested`. Pipelines have no way to stop a build that ships a rejected or unreviewed component, so teams check the Components tab by hand.

## What Changes

- `evaluate-gates` gets a fourth gate, for the project approval status of the scan's own components (identified components and dependencies included in reports). Other scans' components in the project are not counted.
- Without a flag, the gate prints how many of the scan's components are approved, pending, rejected or not requested, and never fails.
- `--fail-on-approval-status STATUSES` (comma-separated: `pending`, `rejected`, `not_requested`) fails the gate when any component of the scan has one of them, and lists up to 20 of those components.
- The command stays read-only by default. `--request-approvals` requests project approval for the scan's components that have none yet before the gate reads them; this writes to Workbench and can notify approvers.
- A failing approvals gate links to the project's scan list (where each scan's menu has Request approvals) for `not_requested`, and to the project's Components tab for `pending` or `rejected`. The `not_requested` link also suggests `--request-approvals`.
- The gate needs Workbench 2026.3.0. On older servers it is skipped with a notice, and fails when `--fail-on-approval-status` is set.

## Capabilities

### Modified Capabilities

- `evaluate-gates-command`: a component approvals gate, `--fail-on-approval-status` and `--request-approvals`.

## Non-goals

- Approving, rejecting or commenting on components from the CLI.
- A project-wide approvals gate (every scan's components).
- Approval status in `show-results` or `download-reports`.
- Gating on supplier, license category or component origin.

## Impact

- `handlers/evaluate_gates.py`, `cli/parser.py`
- SDK layer (out of spec scope): `ProjectsClient.get_components_and_approvals`, a `component_approval` client, `ComponentApprovalService`, project links in `WorkbenchLinks`
- Unit, API and integration tests for the gate, the service and the flags
- Wiki: `evaluate-gates.md`
- Release notes: new gate, both flags, the 2026.3.0 requirement, and that `--request-approvals` writes to Workbench
