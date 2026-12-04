# Design

## Context

Component approval is per (project, component). Workbench 2026.3.0 added `projects.get_project_components_and_approvals`: every component across the project's active scans with its approval status, including the synthetic `not_requested`. It has no scan filter and needs project edit access (member, creator or `PROJECT_UPDATE_ANY`). Request fields are in `api/clients/projects/schema.md`.

Modules: `handlers/evaluate_gates.py` (`_check_approvals_gate`, summary, next steps), `cli/parser.py` (flags), `api/services/component_approval_service.py` (`ComponentApprovalService`, `ScanApprovals`, `approval_status`), `api/services/links_service.py` (project links). The service and clients stay on the SDK side of the boundary; the handler sees only `client.approvals` and `client.links`.

## Decisions

### 1. Scope the gate to the scan

The scan's component ids are its identified components (`get_scan_identified_components`) plus dependency rows with `include_in_report` set (`get_dependency_analysis_results`), which is how Workbench builds the project list. The gate keeps the project rows with those ids. Cost: two scan calls plus one call per 500 project components.

*Rejected:* counting the whole project. A rejected component from another scan would fail a build that does not ship it.

### 2. Read-only by default; `--request-approvals` opts in

Requesting approval (`component_approval.approval_request_generation`) writes to Workbench and notifies approvers. Doing it on every run would change existing pipelines after an upgrade and need write access. The failing gate links to where a person requests approvals and names the flag.

### 3. Fail closed only when asked

As with the other gates, an API or network error fails the approvals gate only when `--fail-on-approval-status` is set. An unsupported server fails it on the same condition.

### 4. Paging

Pages of 500 are read until `count_results` rows have arrived or a page is empty, so a server that caps pages lower is still read in full; a short read is logged as a warning. Scan components absent from the project list are not counted and are reported with a warning.

## Risks

- `not_requested` also covers components that cannot be requested yet (on files not marked identified). The pending-files gate already reports those files.
- The project list can be large; the gate adds one call per 500 components.
