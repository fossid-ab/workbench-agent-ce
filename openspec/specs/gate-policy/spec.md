# gate-policy Specification

## Purpose
Count the policy warnings of a scan, and name the files and dependencies that cause them. This is the collaboration surface for `services/gates/policy.py`.

## Requirements

### Requirement: Policy gate
The command SHALL read `policy_warnings_total` from either the nested `data` object or the top-level payload, falling back to `total`. A response without a count MUST be a failed read, never zero. With `--fail-on-policy`, a positive count or a failed read MUST fail the gate. Without that flag, warnings or failed reads MUST keep the gate passing.

#### Scenario: Policy warnings fail the build
- **WHEN** the warning count is positive and `--fail-on-policy` is set
- **THEN** the policy gate fails

#### Scenario: No count in the response
- **WHEN** Workbench answers without a policy warning count and `--fail-on-policy` is set
- **THEN** the policy gate fails and the summary shows the check as failed

### Requirement: Policy warning entry
The gate entry SHALL count identified files and dependencies apart when Workbench counts them separately, each as one of its `parts` with its own link. A policy warning MUST have risk `medium`. A file's finding SHALL link to that file in the audit view, or to the Identified tab when there is no page per file, and one for dependencies to the Dependencies tab.

#### Scenario: Policy warnings in files and dependencies
- **WHEN** Workbench counts 51 policy warnings in identified files and 522 in dependencies
- **THEN** the policy gate's summary gives both counts and its links are the Identified tab and the Dependencies tab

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

### Requirement: Policy messages
The gate's summary SHALL be `6 files and 27 dependencies have policy warnings.`, naming only sources with warnings. Files or dependencies that could not be listed SHALL have one finding with that text for their source.

#### Scenario: Warnings without a split
- **WHEN** Workbench counts 3 policy warnings without saying where
- **THEN** the gate's summary is `This scan has 3 policy warnings.`

### Requirement: Policy file messages
A file's summary SHALL be `This file carries the <license> license, which triggers the <category> policy rule.`, or `... which triggers a policy rule.` for a rule about one license. It SHALL name only the licenses that trigger a rule: the file's own, or those of the component it was identified as, looked up for at most 100 files. Without a known license for every rule it SHALL be `This file has a policy warning for <license>.`, or `... for <category> licenses.`

#### Scenario: File license
- **WHEN** an identified file has the licenses MIT and GPL-3.0-only, and the strong copyleft category has a policy
- **THEN** its summary is `This file carries the GPL-3.0-only license, which triggers the Strong Copyleft policy rule.`

#### Scenario: License lookup fails
- **WHEN** Workbench returns an error for that file's identification
- **THEN** its summary is `This file has a policy warning for strong copyleft licenses.`

### Requirement: Policy dependency messages
One dependency with a known license SHALL have the summary `<name> <version> carries the <license> license, which triggers the <category> policy rule.` Otherwise it SHALL be `27 dependencies trigger policy rules: <names>.`, each name with its license when known, and the message SHALL say which rule each triggers.

#### Scenario: Dependencies
- **WHEN** 27 dependencies have policy warnings and can be listed
- **THEN** the summary names three of them, then says `and 24 more`
