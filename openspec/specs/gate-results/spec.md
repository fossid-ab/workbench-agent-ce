# gate-results Specification

## Purpose
The SCM-neutral record of what `evaluate-gates` found: gate entries, findings with risk, blocking and Workbench links, and the rules they cite, written as JSON (`gate-results.schema.json`) for annotators and other tools. This is the collaboration surface for `services/gate_results/`.

## Requirements

### Requirement: Gate results model
The gate results SHALL hold `schema_version` `"1"`, the generator name and version, the generation time, the Workbench URL and version, the project and scan with their Workbench page URLs when known, one entry per gate, the overall result, a list of findings, and the rules those findings use. Each gate entry MUST give its read status (`ok`, `failed` or `not_supported`), whether its `--fail-on-*` option was given, whether it passed, and its count.

#### Scenario: Clean scan
- **WHEN** every gate reads successfully and finds nothing
- **THEN** the results have every gate at status `ok` and an empty findings list

### Requirement: Published schema
The gate results JSON MUST validate against `services/gate_results/gate-results.schema.json` (JSON Schema draft 2020-12) for its `schema_version`. The schema SHALL be shipped with the package, readable through `load_schema()`, and documented field by field in `schema.md` next to it with a complete example file. A change to the JSON's fields MUST update the schema, the reference and the example together.

#### Scenario: Output drifts from the schema
- **WHEN** the builder writes a field the schema does not define
- **THEN** the schema test fails

### Requirement: Finding fields and order
Each finding MUST have an `id`, `kind`, `rule_id`, `risk`, `blocking`, a plain-text `title`, a one-sentence plain-text `summary`, a markdown `message` and `location`, which is a path with begin and end line or null for the whole scan. It SHALL have `component`, `license`, `links` and kind-specific `details` when known. Findings MUST be sorted blocking first, then by risk from `critical` to `info`, then by kind, location path and title.

#### Scenario: Blocking sorts first
- **WHEN** a non-blocking `critical` finding and a blocking `low` finding are present
- **THEN** the blocking finding is listed first

### Requirement: Rules for SCM rule lists
Each finding's `rule_id` SHALL refine its kind (for example `pending-identification/snippet`, `vulnerability/critical`, `component-approval/rejected`). The results SHALL hold `rules`, a map from every `rule_id` the findings use, and no other, to a plain-text name, description and help URL, so that SARIF and SonarQube exporters can list rules without their own text.

#### Scenario: Rules follow findings
- **WHEN** the findings are one pending file and one critical vulnerability group
- **THEN** `rules` holds exactly `pending-identification/file` and `vulnerability/critical`

### Requirement: Vulnerability scores
Each CVE in a vulnerability finding SHALL carry its CVSS base score, CVSS version, vector, EPSS score and whether it is in CISA's KEV catalog, as Workbench reports them, with null or empty for unknown values. Each component and each severity group SHALL carry the highest base score among its counted CVEs; suppressed CVEs MUST NOT raise it.

#### Scenario: Suppressed CVE scores higher
- **WHEN** a group's counted CVEs score at most 9.8 and a VEX-suppressed CVE of the same severity scores 10
- **THEN** the group's `max_base_score` is 9.8

### Requirement: Stable fingerprints
A finding's `id` MUST be derived only from its kind and subject: the repository-relative file path, the rejected component's name and version, or for a grouped component or dependency finding its severity, approval status or source and the sorted names and versions it lists. It MUST NOT depend on message, risk, the policy rules broken or the options given.

#### Scenario: Option changes blocking
- **WHEN** the same pending file is reported in two runs with `--fail-on-pending`, one of them also with `--fail-on-policy`
- **THEN** both findings have the same `id`

### Requirement: Pending file findings
The builder SHALL produce one `pending_identification` finding per pending file, located at that file from line 1 unless its top match is a snippet with known lines.

#### Scenario: Pending file
- **WHEN** `src/a.c` is pending and its top match is a full-file match
- **THEN** the results hold a `pending_identification` finding located at `src/a.c` line 1

### Requirement: Snippet line ranges
When a pending file's top match is `partial`, its finding SHALL be located at the first contiguous block of lines the match covers in the scanned file, and SHALL list every block in its details with the source used. Without known lines it MUST stay at line 1. A `full` match MUST NOT trigger a matched-lines call.

#### Scenario: Snippet in two blocks
- **WHEN** a pending file's top match is partial and covers lines 3 to 4 and line 8 of the scanned file
- **THEN** its finding is located at lines 3 to 4 and lists both blocks

### Requirement: Snippet line sources
Snippet lines MUST come from the match's local highlight blocks read against the file in the working directory, and otherwise from the `local_file` lines of `get_matched_lines`. Lines of the matched component file (`mirror_file`) MUST NOT be used. A file that is missing, outside the working directory, or shorter than a highlight block MUST NOT be used for highlight blocks.

#### Scenario: Only matched component lines known
- **WHEN** the file is not in the working directory and `get_matched_lines` returns an empty `local_file` and a non-empty `mirror_file`
- **THEN** the finding is located at line 1 and records the lines as unavailable

### Requirement: Vulnerability findings by severity
The builder SHALL produce one `vulnerability` finding per severity, titled "Components with <Severity> Severity Vulnerabilities", listing the components whose highest counted CVE has that severity, each once, with its CVEs in the details. Vulnerability findings MUST have a null location and link to the scan's security review page.

#### Scenario: Two CVEs in one component
- **WHEN** a component has a critical and a medium counted vulnerability
- **THEN** it is listed only in the critical finding, with both CVEs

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

### Requirement: VEX in findings
A CVE the vulnerability gate does not count because of its VEX state MUST NOT place a component in a severity group or make a finding. Each severity finding SHALL state how many CVEs of that severity VEX suppressed. Suppressed CVEs of other severities SHALL be counted in the gate entry only. With `--ignore-vex`, VEX MUST NOT change findings.

#### Scenario: Suppressed CVEs
- **WHEN** one component has a counted critical CVE, 54 critical CVEs elsewhere have VEX state `not_affected`, and `--fail-on-vuln-severity` is set
- **THEN** the critical finding lists one component and its `message` says "54 Critical CVEs are suppressed by VEX"

#### Scenario: Everything suppressed
- **WHEN** every CVE is suppressed by VEX
- **THEN** there is no vulnerability finding, the gate's summary is empty, and its entry gives the suppressed count

### Requirement: Repository-relative paths
File findings MUST be located at the path relative to the working directory: a leading `./` dropped, a path that read as absolute lies in the working directory made relative to it, or a first folder named like the working directory dropped when the rest exists there. A changed path SHALL keep Workbench's in the details, which Workbench links and lookups use.

#### Scenario: Blind scan with an absolute path
- **WHEN** a blind scan of `/repo` stores `repo/src/a.c` and evaluate-gates runs in `/repo`
- **THEN** the finding is located at `src/a.c`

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

### Requirement: Risk follows content
Risk MUST NOT depend on gate options. A pending file MUST be `high` when its top match's file or component license category is `STRONG_COPYLEFT` or `WEAK_COPYLEFT`, and `low` otherwise, including when it has no match or was not looked up. A policy warning and a check error MUST be `medium`. A vulnerability finding MUST take its severity, with `other` as `info`. An approval finding MUST be `high` when `rejected` and `low` when `pending` or `not_requested`.

#### Scenario: Copyleft match
- **WHEN** a pending file's top match is licensed `GPL-2.0-only` (`STRONG_COPYLEFT`)
- **THEN** its finding has risk `high`

### Requirement: Bounded top-match lookups
The command SHALL look up the top KB match of at most 100 pending files, at most 8 at a time. Files beyond the limit, and files whose lookup fails, MUST be reported without a top match. The pending files gate entry SHALL record how many files were looked up. A failed lookup MUST NOT fail the command.

#### Scenario: More pending files than the limit
- **WHEN** a scan has 250 pending files
- **THEN** 100 are looked up and 150 are reported without a top match, with risk `low`

### Requirement: Workbench links
Each finding SHALL link to the Workbench page where it is resolved when links are available: a pending file to that file in the audit view on Workbench 2026.1 or later and to the scan's pending list before that; policy warnings to the policy review page; vulnerabilities to the scan's security review page; component approvals to the project's Components tab.

#### Scenario: Pending file on 2026.1
- **WHEN** a file is pending and Workbench is 2026.1 or later
- **THEN** its finding links to `<base>/nui/scans/<id>/audit/all?path=<base64 of the path, URL-encoded>`

### Requirement: Finding gate
Every finding SHALL name its gate: `pending_files`, `policy_warnings`, `vulnerabilities` or `component_approvals`. A check error's gate SHALL be the gate that could not be read.

#### Scenario: Check error gate
- **WHEN** the policy warnings read fails
- **THEN** its check error finding has gate `policy_warnings`

### Requirement: Gate summaries and links
Every gate entry SHALL have a plain-text `summary` of what it found, the `risk` of it, a `breakdown` of its counts, one of its `parts` per source of policy warnings, and `links` to where its findings are handled in Workbench, built from the gates' own reads and never from findings. They MUST be the same in every mode. The summary MUST name no files or components, MUST be empty when the gate read nothing, and SHALL say so when the gate could not be read or is not supported. It SHALL give: for pending files, how many; for policy warnings, how many identified files and dependencies when Workbench counts them separately, each with its own link; for vulnerabilities, how many components by worst counted severity; for component approvals, how many components in each status, including `approved` and `not_requested`. The vulnerabilities entry SHALL also give how many CVEs were counted and how many VEX suppressed. Its text follows the message requirements below.

#### Scenario: Pending files summary
- **WHEN** two files are pending
- **THEN** the pending files gate's summary is `2 files have matches to review.` and its link is the scan's pending list

#### Scenario: Policy warnings in files and dependencies
- **WHEN** Workbench counts 51 policy warnings in identified files and 522 in dependencies
- **THEN** the policy gate's summary gives both counts and its links are the Identified tab and the Dependencies tab

#### Scenario: Component with two severities
- **WHEN** one component has a critical and a medium counted CVE and another has two high ones
- **THEN** the vulnerability gate's breakdown is 1 critical and 1 high component, and its entry gives 4 counted CVEs

#### Scenario: Every approval status
- **WHEN** 8 components are approved, 4 pending and 1 not requested, without `--fail-on-approval-status`
- **THEN** the approvals gate's summary gives all three counts

#### Scenario: Clean gate
- **WHEN** no file is pending
- **THEN** the pending files gate's summary is empty

### Requirement: Dependency parts
A finding that groups dependencies SHALL have in `parts` one entry per dependency whose manifest is known: a stable id, the component, a summary, action and message, and the manifest's location. Every other finding's `parts` MUST be empty. A part SHALL be at the line that names the direct dependency, or line 1 when none does, and its summary SHALL name the direct dependency when that is another one. The finding itself MUST still cover every dependency.

#### Scenario: Transitive dependency
- **WHEN** a vulnerable dependency comes with `tap`, which `package.json` lists on line 42
- **THEN** its part is at `package.json` line 42 and says that `tap` brings it in

### Requirement: Manifests are never guessed
The manifest MUST be one that Workbench reports, or one in the checkout that declares the project's name. When there is none, the dependency MUST have no part. A path outside the checkout MUST NOT be used or read.

#### Scenario: Another repository's checkout
- **WHEN** `evaluate-gates` runs in a checkout whose manifests declare other projects
- **THEN** the dependencies have no parts

### Requirement: Dependency list only for failing gates
The dependency list SHALL be fetched for vulnerabilities only in `detailed` mode when that gate fails. If it cannot be fetched, the command MUST warn and report the findings without parts.

#### Scenario: Dependencies cannot be listed
- **WHEN** the vulnerabilities gate fails and the dependency list returns an error
- **THEN** its findings are reported with empty `parts` and the command prints a warning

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

### Requirement: Message texts
Every gate entry with something to say and every finding SHALL have a `summary`, saying what was found, and an `action`, saying what to do. A gate entry's `action` MUST be empty when there is nothing to do. Unless stated otherwise, the action is `Review it in Workbench.` or, for several, `Review them in Workbench.`

#### Scenario: License not known
- **WHEN** a pending file matches lib 1.0 and no license is known
- **THEN** its summary is `This file matches lib 1.0.`

#### Scenario: One pending file
- **WHEN** one file is pending
- **THEN** the gate's summary is `1 file has matches to review.` and its action `Review it in Workbench.`

### Requirement: Message style
Counts of one MUST use singular forms. Lists SHALL name at most three items, then `and N more`. An unknown part, such as a license or reason, MUST be left out with the words around it. Texts MUST NOT repeat the finding's path or lines, or name an approver.

#### Scenario: Rejected component with an approver
- **WHEN** a user rejected openssl 1.1.1 with the comment `GPL not allowed`
- **THEN** the finding's summary gives the comment, its details give the approver, and no text names them

### Requirement: Markdown messages
A finding's `message` SHALL be markdown that starts with its summary and action and adds what does not fit in them: the match's source, the matched lines, the policy rules, or every component up to the message limit.

#### Scenario: More components than the summary names
- **WHEN** 5 components have critical vulnerabilities
- **THEN** the summary names 3 and says `and 2 more`, and the message lists all 5

### Requirement: Pending file messages
The gate's summary SHALL be `4 files have matches to review.` A finding's summary SHALL be `This file matches <component>, licensed as <license>.`, or `Part of this file matches ...` for a partial match, with the component's name and version. Without a known match it SHALL be `This file has matches.`

#### Scenario: Snippet
- **WHEN** lines 11 to 104 of a pending file match ply 3.10, licensed as BSD-3-Clause
- **THEN** its summary is `Part of this file matches ply 3.10, licensed as BSD-3-Clause.` and its location gives the lines

#### Scenario: Beyond the lookup limit
- **WHEN** a pending file was not looked up
- **THEN** its summary is `This file has matches.`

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

### Requirement: Vulnerability messages
The gate's summary SHALL be `5 components have vulnerabilities: 2 critical, 3 high.`, leaving out severities with no components. A finding's summary SHALL be `2 components have critical vulnerabilities: <names>.`

#### Scenario: Two components
- **WHEN** lib 1.0 and foo 2.3 are worst rated critical and `--fail-on-vuln-severity critical` is set
- **THEN** the finding's summary is `2 components have critical vulnerabilities: foo 2.3 and lib 1.0.`

### Requirement: Approval messages
The gate's summary SHALL be `4 components are pending approval.` when all have one status, and otherwise `13 components: 1 rejected, 4 pending approval, 2 without an approval request, 6 approved.` Findings SHALL say `<component> is rejected for use in this project: "<reason>".` with the action `Remove or replace it.`; `4 components are pending approval: <names>.`; and `2 components have no approval request: <names>.` with the action `Request approval in Workbench.`

#### Scenario: Rejected without a reason
- **WHEN** openssl 1.1.1 is rejected without a comment
- **THEN** its summary is `openssl 1.1.1 is rejected for use in this project.` and its action is `Remove or replace it.`

### Requirement: Messages for gates that could not be checked
A gate whose read failed SHALL say `<Gate> could not be checked: <error>.` with the action `Re-run the job. If it fails again, check Workbench.` The approvals gate on a Workbench version without approvals SHALL say `This Workbench version cannot check component approvals.` and, when `--fail-on-approval-status` was given, have the action `Upgrade Workbench, or remove --fail-on-approval-status.`

#### Scenario: Policy read fails
- **WHEN** reading policy warnings fails with `timeout`
- **THEN** the summary is `Policy warnings could not be checked: timeout.`
