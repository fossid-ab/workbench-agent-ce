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
A finding's `id` MUST be derived only from its kind and subject: the repository-relative file path, the policy rule, or for a grouped component finding its severity or approval status and the sorted names and versions of its components. It MUST NOT depend on message, risk or blocking.

#### Scenario: Option changes blocking
- **WHEN** the same pending file is reported once with `--fail-on-pending` and once without
- **THEN** both findings have the same `id`

### Requirement: Pending file findings
The builder SHALL produce one `pending_identification` finding per pending file, located at that file from line 1 unless its top match is a snippet with known lines.

#### Scenario: Pending file
- **WHEN** `src/a.c` is pending and its top match is a full-file match
- **THEN** the results hold a `pending_identification` finding located at `src/a.c` line 1

### Requirement: Policy warning findings
The builder SHALL produce one `policy_warning` finding per file with a policy warning, located at that file, when Workbench reports the file, and otherwise one per policy rule with findings and a null location. When the rules cannot be read but the gate counted warnings, it SHALL produce one `policy_warning` finding for the total with a null location.

#### Scenario: Policy rules cannot be read
- **WHEN** the policy gate counts 3 warnings and reading the policy rules returns an API error
- **THEN** the results hold one `policy_warning` finding for 3 warnings with a null location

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
The builder SHALL produce one `component_approval` finding per approval status among `rejected`, `pending` and the statuses in `--fail-on-approval-status`, listing its components with approver and comment. `approved` components and ungated `not_requested` ones MUST NOT produce a finding. Approval findings MUST have a null location.

#### Scenario: Approved and unrequested components
- **WHEN** one scan component is `approved` and another `not_requested`, without `--fail-on-approval-status not_requested`
- **THEN** the results hold no `component_approval` finding

### Requirement: VEX in findings
A CVE the vulnerability gate does not count because of its VEX state MUST NOT place a component in a severity group or make a finding blocking. Each severity finding SHALL state how many CVEs of that severity VEX suppressed; suppressed severities with no group SHALL be reported in one non-blocking `info` finding. With `--ignore-vex`, VEX MUST NOT change findings.

#### Scenario: Suppressed CVEs
- **WHEN** one component has a counted critical CVE and 54 critical CVEs elsewhere have VEX state `not_affected`
- **THEN** the critical finding lists one component and says "54 Critical CVEs are suppressed by VEX"

### Requirement: Repository-relative paths
File findings MUST be located at the path relative to the working directory: a leading `./` dropped, a path that read as absolute lies in the working directory made relative to it, or a first folder named like the working directory dropped when the rest exists there. A changed path SHALL keep Workbench's in the details, which Workbench links and lookups use.

#### Scenario: Blind scan with an absolute path
- **WHEN** a blind scan of `/repo` stores `repo/src/a.c` and evaluate-gates runs in `/repo`
- **THEN** the finding is located at `src/a.c`

### Requirement: Read errors are findings
When a gate's read fails, its entry MUST have status `failed` and the results MUST hold one `check_error` finding for it with a null location, blocking when that gate's `--fail-on-*` option is given. An unsupported gate MUST have status `not_supported` and produce no finding.

#### Scenario: Policy read fails
- **WHEN** reading policy warnings returns an API error and `--fail-on-policy` is set
- **THEN** the policy gate entry has status `failed` and the results hold a blocking `check_error` finding

### Requirement: Blocking follows the gate options
A finding MUST be blocking exactly when it fails its gate under the options given: pending files with `--fail-on-pending`; policy warnings with `--fail-on-policy`; a vulnerability finding when its severity is at or above `--fail-on-vuln-severity`; an approval finding when its status is in `--fail-on-approval-status`.

#### Scenario: Below the vulnerability threshold
- **WHEN** a component's highest counted CVE is `medium` and `--fail-on-vuln-severity high` is set
- **THEN** its finding is not blocking and has risk `medium`

### Requirement: Risk follows content
Risk MUST NOT depend on gate options. A pending file MUST be `high` when its top match's file or component license category is `STRONG_COPYLEFT` or `WEAK_COPYLEFT`, and `low` otherwise, including when it has no match or was not looked up. A policy warning and a check error MUST be `medium`. A vulnerability finding MUST take its severity, with `other` and the VEX finding as `info`. An approval finding MUST be `high` when `rejected` and `low` when `pending` or `not_requested`.

#### Scenario: Copyleft match
- **WHEN** a pending file's top match is licensed `GPL-2.0-only` (`STRONG_COPYLEFT`)
- **THEN** its finding has risk `high`

### Requirement: Bounded top-match lookups
The builder SHALL look up the top KB match of at most 100 pending files, at most 8 at a time. Files beyond the limit, and files whose lookup fails, MUST be reported without a top match. The pending files gate entry SHALL record how many files were looked up. A failed lookup MUST NOT fail the command.

#### Scenario: More pending files than the limit
- **WHEN** a scan has 250 pending files
- **THEN** 100 are looked up and 150 are reported without a top match, with risk `low`

### Requirement: Workbench links
Each finding SHALL link to the Workbench page where it is resolved when links are available: a pending file to that file in the audit view on Workbench 2026.1 or later and to the scan's pending list before that; policy warnings to the policy review page; vulnerabilities to the scan's security review page; component approvals to the project's Components tab.

#### Scenario: Pending file on 2026.1
- **WHEN** a file is pending and Workbench is 2026.1 or later
- **THEN** its finding links to `<base>/nui/scans/<id>/audit/all?path=<base64 of the path, URL-encoded>`
