# Projects API schema reference

Derived from Workbench API docs, live fixtures (`tests/api/support/fixtures/2026.1.0/`),
live probes (`tests/api/clients/projects/test_projects_operations_live.py`), and
`ProjectsClient` implementation.  
Auth fields (`username`, `key`) are added by `BaseAPI`.

See [`quirks.md`](quirks.md) for Workbench 2026.1 error text variants.

Legend: **R** = required in API `data`, **O** = optional.

## Actions overview

| Action | Client method | Implemented |
|--------|---------------|-------------|
| `list_projects` | `list_projects()` | Yes |
| `get_information` | `get_information()` | Yes |
| `get_all_scans` | `get_all_scans()` | Yes |
| `create` | `create()` | Yes |
| `update` | `update()` | Yes |
| `generate_report` | `generate_report()` | Yes |
| `check_status` | `check_status()` | Yes |
| `get_policy_warnings_info` | `get_policy_warnings_info()` | Yes |
| `get_project_components_and_approvals` | `get_components_and_approvals()` | Yes (2026.3.0+) |

---

## `list_projects`

### Request (`data`)

Empty object `{}`.

### Response `data`

| Field (per item) | Notes |
|------------------|-------|
| `id`, `project_code`, `project_name` | Contract-required |
| `creator`, `created`, `updated`, `scans`, `warnings` | Often strings on 2026.1 |
| `limit_date`, `product_code`, `product_name`, `description`, `comment` | |
| `is_archived`, `jira_project_key`, `policy_rules`, `is_member` | |

---

## `get_information`

### Request (`data`)

| Field | API | Client param |
|-------|-----|--------------|
| `project_code` | **R** | `project_code` |

### Response `data`

Project detail dict (`id`, `project_code`, `project_name`, `owner_email`, …).

---

## `get_all_scans`

### Request (`data`)

| Field | API | Client param |
|-------|-----|--------------|
| `project_code` | **R** | `project_code` |

### Response `data`

Array of scan objects (`id`, `code`, `name`, …). Unknown project → client returns `[]`.

---

## `get_project_components_and_approvals`

Workbench 2026.3.0+. The project's components across its active scans (identified
components plus dependencies included in reports), each with its approval status.

### Request (`data`)

| Field | API | Client param |
|-------|-----|--------------|
| `project_code` | **R** (or `project_id`) | `project_code` |
| `page` | O (default 1) | `page` |
| `records_per_page` | O (default 25, max 500) | `records_per_page` (client default 500) |
| `approval_statuses` | O | `approval_statuses`: `approved`, `rejected`, `pending`, `not_requested` |

Also accepts `order_by`, `direction`, `origin`, `license_categories`,
`license_identifiers`, `search_value`, `supplier_name` (not used by the client).
An unknown filter value is a request error, not an empty list.

### Response `data`

| Field | Notes |
|-------|-------|
| `list` | Rows: `id` (the component id), `name`, `version`, `purl`, `origin` (`identified` / `dependency`), `approval_status`, `approval_comment`, `approver_username`, vulnerability counts, … |
| `count_results` | Total rows matching the filter |
| `orphaned_approvals_count` | Approvals whose component left the project; not in `list` |

`approval_status` `not_requested` is synthetic: the component has no approval request.
Needs project edit access (member, creator or `PROJECT_UPDATE_ANY`), not only view access.
Approval requests are created by `component_approval.approval_request_generation`
(see `../component_approval/quirks.md`), not by a `scans` action.

---

## `get_policy_warnings_info`

Operation id: `projects_get_policy_warnings_info`.

### Request (`data`)

| Field | API | Client param |
|-------|-----|--------------|
| `project_code` | **R** | `project_code` |
| `type` | O | `warning_type` — enum: `identifications` (default), `dependencies`, `all` |

### Response `data`

| Field | Type | Notes |
|-------|------|-------|
| `scans_with_warnings` | int or null | Scans in the project with at least one warning |
| `warnings_counter` | int or null | Total warning count for the selected `type` |
| `scans_list` | list or null | Per-scan entries when warnings exist |

### `scans_list` item

| Field | Notes |
|-------|-------|
| `scan_id` | Scan id (2026.1 live) |
| `scan_name` | Display name |
| `scan_code` | Scan code |

When there are no warnings for the requested `type`, counters may be ``null`` and
``scans_list`` may be ``null`` (observed for ``dependencies`` on Test Project).

Use ``PolicyService.get_project_*_policy_warnings`` for typed access; see
[`../../services/policy_service.py`](../../services/policy_service.py).

---

## `create`

### Request (`data`)

| Field | API | Client param |
|-------|-----|--------------|
| `project_name` | **R** | `project_name` |
| `product_code` | O | `product_code` |
| `product_name` | O | `product_name` |
| `description` | O | `description` |
| `comment` | O | `comment` |
| `limit_date` | O | `limit_date` |
| `jira_project_key` | O | `jira_project_key` |

### Response `data`

| Field | Notes |
|-------|-------|
| `project_code` | Auto-generated; returned as string |

---

## `update`

### Request (`data`)

| Field | API | Client param |
|-------|-----|--------------|
| `project_code` | **R** | `project_code` |
| `project_name` | **R** | `project_name` |
| `product_code` | O | `product_code` |
| `product_name` | O | `product_name` |
| `description` | O | `description` |
| `comment` | O | `comment` |
| `limit_date` | O | `limit_date` |
| `jira_project_key` | O | `jira_project_key` |
| `new_project_owner` | O | `new_project_owner` |

### Response `data`

| Field | Notes |
|-------|-------|
| `project_id` | Returned as int by client |

---

## `generate_report`

### Request (`data`)

Caller-defined. Typical keys (via `ReportService`):

| Field | Notes |
|-------|-------|
| `project_code` | **R** (effective) |
| `report_type` | e.g. `xlsx`, `spdx`, `cyclone_dx` |
| `async` | `"1"` for async project reports |
| `selection_type`, `selection_view`, `disclaimer` | O |
| `include_vex`, `report_content_type`, `include_dep_det_info` | O |

Client forwards `payload_data` unchanged.

### Response `data`

| Field | Notes |
|-------|-------|
| `process_queue_id` | int via client |

---

## `check_status`

### Request (`data`)

| Field | API | Client param |
|-------|-----|--------------|
| `process_id` | **R** | `process_id` (sent as string) |
| `type` | **R** | `process_type` |

### Response `data`

Status dict (e.g. `status`, `progress`).
