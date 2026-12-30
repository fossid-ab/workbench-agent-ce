# Spec Delta

## ADDED Requirements

### Requirement: Finding gate
Every finding SHALL name its gate: `pending_files`, `policy_warnings`, `vulnerabilities` or `component_approvals`. A check error's gate SHALL be the gate that could not be read.

#### Scenario: Check error gate
- **WHEN** the policy warnings read fails
- **THEN** its check error finding has gate `policy_warnings`

### Requirement: Gate summaries and links
Every gate entry SHALL have a plain-text `summary` of what it found and `links` to where its findings are handled in Workbench, built from the gates' own reads. The summary MUST be empty when the gate has no findings, MUST name no files or components, and for a failed read SHALL be the check error's summary, with a link to the scan. Policy warnings SHALL be split into identified files and dependencies when Workbench counts them separately, each with its own link.

#### Scenario: Pending files summary
- **WHEN** two files are pending
- **THEN** the pending files gate's summary is `2 files are pending identification.` and its link is the scan's pending list

#### Scenario: Policy warnings in files and dependencies
- **WHEN** Workbench counts 51 policy warnings in identified files and 522 in dependencies
- **THEN** the policy gate's summary gives both counts and its links are the Identified tab and the Dependencies tab

#### Scenario: Clean gate
- **WHEN** a gate has no findings
- **THEN** its summary is empty


### Requirement: Policy findings per source
The builder SHALL produce one `policy_warning` finding per source with warnings, from the policy gate's own counts and with a null location: identified files (`policy-warning/files`, linking to the Identified tab) and dependencies (`policy-warning/dependencies`, linking to the Dependencies tab), each with its count. It MUST NOT look up policy rules; Workbench shows which rule each file or dependency triggers. Without a split, it SHALL produce one finding for the total (`policy-warning`).

#### Scenario: Warnings in files and dependencies
- **WHEN** Workbench counts 51 identified files and 522 dependencies with policy warnings
- **THEN** the results hold a `policy-warning/files` finding with count 51 and a `policy-warning/dependencies` finding with count 522

#### Scenario: No split
- **WHEN** the policy gate counts 3 warnings without saying where
- **THEN** the results hold one `policy-warning` finding for 3 warnings

## REMOVED Requirements

### Requirement: Policy warning findings
**Reason**: Findings per policy rule needed an extra Workbench call and repeated what Workbench shows; replaced by one finding per source from the gate's own counter.
**Migration**: Read `policy-warning/files` and `policy-warning/dependencies` findings (`details.source`, `details.count`) instead of per-rule findings; see "Policy findings per source".
