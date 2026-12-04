# Tasks

## 1. SDK (out of spec scope)

- [x] 1.1 `ProjectsClient.get_components_and_approvals` with `schema.md` entry and request manifest
- [x] 1.2 `ComponentApprovalClient.approval_request_generation` (`component_approval` group) and `quirks.md`
- [x] 1.3 `ComponentApprovalService`: version check, scan component ids, paging, scan-scoped approvals
- [x] 1.4 `WorkbenchLinks.project_scans` / `project_components`

## 2. CLI and gate

- [x] 2.1 `--fail-on-approval-status` (comma-separated, validated) and `--request-approvals`, with epilog examples
- [x] 2.2 Approvals gate: counts, fail list, unsupported version, API errors, missing components
- [x] 2.3 Summary line and next-step links

## 3. Tests

- [x] 3.1 Unit tests for the gate, summary, next steps and flags
- [x] 3.2 Service, client, payload and link tests
- [x] 3.3 Integration tests through `main()`: read-only default, failing status, passing status, request order
- [x] 3.4 Live check against SDK-TEST-DND (manual): read-only and `--request-approvals`

## 4. Docs

- [x] 4.1 Wiki `evaluate-gates.md`
- [ ] 4.2 Release notes
- [x] 4.3 Merge the spec delta into `openspec/specs/evaluate-gates-command/spec.md` and archive this change
