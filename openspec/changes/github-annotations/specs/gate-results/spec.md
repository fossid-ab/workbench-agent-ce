# Spec Delta

## ADDED Requirements

### Requirement: Finding gate
Every finding SHALL name its gate: `pending_files`, `policy_warnings`, `vulnerabilities` or `component_approvals`. A check error's gate SHALL be the gate that could not be read.

#### Scenario: Check error gate
- **WHEN** the policy warnings read fails
- **THEN** its check error finding has gate `policy_warnings`

### Requirement: Gate summaries and links
Every gate entry SHALL have a plain-text `summary` of what it found and `links` to where its findings are handled in Workbench, built from the gates' own reads. The summary MUST be empty when the gate has no findings, MUST name no files or components, and for a failed read SHALL be the check error's summary, with a link to the scan.

#### Scenario: Pending files summary
- **WHEN** two files are pending
- **THEN** the pending files gate's summary is `2 files are pending identification.` and its link is the scan's pending list

#### Scenario: Clean gate
- **WHEN** a gate has no findings
- **THEN** its summary is empty
