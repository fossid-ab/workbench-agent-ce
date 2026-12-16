# Spec Delta

## MODIFIED Requirements

### Requirement: Gate summaries and links
Every gate entry SHALL have a plain-text `summary` of what it found, a `breakdown` of its counts, and `links` to where its findings are handled in Workbench, built from the gates' own reads and never from findings. They MUST be the same in every mode. The summary MUST name no files or components, MUST be empty when the gate read nothing, and SHALL say so when the gate could not be read or is not supported. It SHALL give: for pending files, how many; for policy warnings, how many identified files and dependencies when Workbench counts them separately, each with its own link; for vulnerabilities, how many components by worst counted severity, how many CVEs, and how many VEX suppressed; for component approvals, how many components in each status, including `approved` and `not_requested`.

#### Scenario: Pending files summary
- **WHEN** two files are pending
- **THEN** the pending files gate's summary is `2 files are pending identification.` and its link is the scan's pending list

#### Scenario: Policy warnings in files and dependencies
- **WHEN** Workbench counts 51 policy warnings in identified files and 522 in dependencies
- **THEN** the policy gate's summary gives both counts and its links are the Identified tab and the Dependencies tab

#### Scenario: Component with two severities
- **WHEN** one component has a critical and a medium counted CVE and another has two high ones
- **THEN** the vulnerability gate's breakdown is 1 critical and 1 high component, and its summary gives 4 CVEs

#### Scenario: Every approval status
- **WHEN** 8 components are approved, 4 pending and 1 not requested, without `--fail-on-approval-status`
- **THEN** the approvals gate's summary gives all three counts

#### Scenario: Clean gate
- **WHEN** no file is pending
- **THEN** the pending files gate's summary is empty

### Requirement: Approval findings by status
The builder SHALL produce one `component_approval` finding per status in `--fail-on-approval-status` that any component has, listing its components with approver and comment. `approved` components MUST NOT produce a finding. Approval findings MUST have a null location.

#### Scenario: Approved and unrequested components
- **WHEN** one scan component is `approved` and another `not_requested`, without `--fail-on-approval-status not_requested`
- **THEN** the results hold no `component_approval` finding

#### Scenario: Pending but not gated
- **WHEN** one component is `rejected` and another `pending`, with `--fail-on-approval-status rejected`
- **THEN** the results hold one finding, for the rejected component

### Requirement: VEX in findings
A CVE the vulnerability gate does not count because of its VEX state MUST NOT place a component in a severity group or make a finding. Each severity finding SHALL state how many CVEs of that severity VEX suppressed. Suppressed CVEs of other severities SHALL be counted in the gate's summary only. With `--ignore-vex`, VEX MUST NOT change findings.

#### Scenario: Suppressed CVEs
- **WHEN** one component has a counted critical CVE, 54 critical CVEs elsewhere have VEX state `not_affected`, and `--fail-on-vuln-severity` is set
- **THEN** the critical finding lists one component and says "54 Critical CVEs are suppressed by VEX"

#### Scenario: Everything suppressed
- **WHEN** every CVE is suppressed by VEX
- **THEN** there is no vulnerability finding and the gate's summary gives the suppressed count

### Requirement: Read errors are findings
When a gate's read fails, its entry MUST have status `failed`, and in `detailed` mode the results MUST hold one `check_error` finding for it with a null location when that gate's `--fail-on-*` option is given. An unsupported gate MUST have status `not_supported` and produce no finding.

#### Scenario: Policy read fails
- **WHEN** reading policy warnings returns an API error and `--fail-on-policy` is set in `detailed` mode
- **THEN** the policy gate entry has status `failed` and the results hold a `check_error` finding

#### Scenario: Advisory read fails
- **WHEN** reading policy warnings returns an API error without `--fail-on-policy`
- **THEN** the policy gate entry has status `failed`, its summary says it could not be read, and there is no finding

### Requirement: Blocking follows the gate options
Findings SHALL be held only in `detailed` mode, and only those that fail their gate under the options given: pending files with `--fail-on-pending`; policy warnings with `--fail-on-policy`; a vulnerability finding when its severity is at or above `--fail-on-vuln-severity`; an approval finding when its status is in `--fail-on-approval-status`. Every finding MUST have `blocking` true.

#### Scenario: Below the vulnerability threshold
- **WHEN** a component's highest counted CVE is `medium` and `--fail-on-vuln-severity high` is set
- **THEN** the component is in the gate's breakdown and in no finding

#### Scenario: Summary mode
- **WHEN** a file is pending with `--fail-on-pending` in `summary` mode
- **THEN** the findings list is empty and the gate entry has `passed` false and count 1

### Requirement: Stable fingerprints
A finding's `id` MUST be derived only from its kind and subject: the repository-relative file path, or for a grouped component or dependency finding its severity, approval status or source and the sorted names and versions it lists. It MUST NOT depend on message, risk, the policy rules broken or the options given.

#### Scenario: Option changes blocking
- **WHEN** the same pending file is reported in two runs with `--fail-on-pending`, one of them also with `--fail-on-policy`
- **THEN** both findings have the same `id`

### Requirement: Risk follows content
Risk MUST NOT depend on gate options. A pending file MUST be `high` when its top match's file or component license category is `STRONG_COPYLEFT` or `WEAK_COPYLEFT`, and `low` otherwise, including when it has no match or was not looked up. A policy warning and a check error MUST be `medium`. A vulnerability finding MUST take its severity, with `other` as `info`. An approval finding MUST be `high` when `rejected` and `low` when `pending` or `not_requested`.

#### Scenario: Copyleft match
- **WHEN** a pending file's top match is licensed `GPL-2.0-only` (`STRONG_COPYLEFT`)
- **THEN** its finding has risk `high`

## ADDED Requirements

### Requirement: Policy findings per file and dependency
With `--fail-on-policy`, the builder SHALL produce one `policy_warning` finding per identified file with a policy warning, located at that file, and one with a null location listing the dependencies with policy warnings. Each file and dependency SHALL name the policy rules it breaks. When a source cannot be read, or does not add up to the gate's own count, the command SHALL print a warning and that source SHALL be one finding with its count and a null location.

#### Scenario: File under two rules
- **WHEN** `src/a.c` breaks a license rule and a license category rule
- **THEN** there is one finding for it, located at `src/a.c`, naming both rules

#### Scenario: Files and dependencies
- **WHEN** 6 identified files and 27 dependencies have policy warnings
- **THEN** there are six file findings and one finding listing 27 dependencies

#### Scenario: List does not match the count
- **WHEN** the gate counts 27 dependencies and 25 match a rule
- **THEN** the command warns and the dependencies are one finding with count 27 and no list

## REMOVED Requirements

### Requirement: Policy findings per source
**Reason**: A count per source does not say what to fix; the gate's summary now gives it.
**Migration**: Read the counts from the policy gate's `breakdown`, and the files and dependencies from "Policy findings per file and dependency".
