# Spec Delta

## ADDED Requirements

### Requirement: Gate results model
The gate results SHALL hold `schema_version` `"1"`, the generator name and version, the generation time, the Workbench URL and version, the project and scan, one entry per gate, the overall result, and a list of findings. Each gate entry MUST give its read status (`ok`, `failed` or `not_supported`), whether its `--fail-on-*` option was given, whether it passed, and its count.

#### Scenario: Clean scan
- **WHEN** every gate reads successfully and finds nothing
- **THEN** the results have every gate at status `ok` and an empty findings list

### Requirement: Finding fields and order
Each finding MUST have an `id`, `kind`, `risk`, `blocking`, `title`, `message` and `location`, which is a path with begin and end line or null for the whole scan. It SHALL have `component`, `license`, `links` and kind-specific `details` when known. Findings MUST be sorted blocking first, then by risk from `critical` to `info`, then by kind, location path and title.

#### Scenario: Blocking sorts first
- **WHEN** a non-blocking `critical` finding and a blocking `low` finding are present
- **THEN** the blocking finding is listed first

### Requirement: Stable fingerprints
A finding's `id` MUST be derived only from its kind and subject: the file path, the component name and version, or the policy rule. It MUST NOT depend on message, risk or blocking.

#### Scenario: Option changes blocking
- **WHEN** the same pending file is reported once with `--fail-on-pending` and once without
- **THEN** both findings have the same `id`

### Requirement: File-level findings
The builder SHALL produce one `pending_identification` finding per pending file, located at that file from line 1. It SHALL produce one `policy_warning` finding per file with a policy warning, located at that file, when Workbench reports the file, and otherwise one per policy rule with warnings and a null location.

#### Scenario: Pending file
- **WHEN** `src/a.c` is pending
- **THEN** the results hold a `pending_identification` finding located at `src/a.c` line 1

### Requirement: Component-level findings
The builder SHALL produce one `vulnerability` finding per component with counted vulnerabilities, listing its CVEs, and one `component_approval` finding per scan component whose approval status is not `approved`. A component finding MUST be located at the component's manifest when Workbench gives it, and have a null location otherwise.

#### Scenario: Two CVEs in one component
- **WHEN** a component has a critical and a medium counted vulnerability
- **THEN** the results hold one `vulnerability` finding for it, with risk `critical`, listing both CVEs

#### Scenario: Approved component
- **WHEN** a scan component is `approved`
- **THEN** it has no `component_approval` finding

### Requirement: VEX in findings
A vulnerability the vulnerability gate does not count because of its VEX state MUST NOT raise its component's risk or make it blocking, and SHALL be listed in that finding's details with its state. A component whose vulnerabilities are all suppressed MUST NOT produce a finding. With `--ignore-vex`, VEX MUST NOT change findings.

#### Scenario: All CVEs suppressed
- **WHEN** a component's only vulnerability has VEX state `not_affected`
- **THEN** the results hold no `vulnerability` finding for it

### Requirement: Read errors are findings
When a gate's read fails, its entry MUST have status `failed` and the results MUST hold one `check_error` finding for it with a null location, blocking when that gate's `--fail-on-*` option is given. An unsupported gate MUST have status `not_supported` and produce no finding.

#### Scenario: Policy read fails
- **WHEN** reading policy warnings returns an API error and `--fail-on-policy` is set
- **THEN** the policy gate entry has status `failed` and the results hold a blocking `check_error` finding

### Requirement: Blocking follows the gate options
A finding MUST be blocking exactly when it fails its gate under the options given: pending files with `--fail-on-pending`; policy warnings with `--fail-on-policy`; a vulnerability finding when a counted CVE is at or above `--fail-on-vuln-severity`; a component approval when its status is in `--fail-on-approval-status`.

#### Scenario: Below the vulnerability threshold
- **WHEN** a component's highest counted CVE is `medium` and `--fail-on-vuln-severity high` is set
- **THEN** its finding is not blocking and has risk `medium`

### Requirement: Risk follows content
Risk MUST NOT depend on gate options. A pending file MUST be `high` when its top match's file or component license category is `STRONG_COPYLEFT` or `WEAK_COPYLEFT`, and `low` otherwise, including when it has no match or was not looked up. A policy warning and a check error MUST be `medium`. A vulnerability finding MUST take its highest counted CVE severity, with `other` as `info`. A component approval MUST be `high` when `rejected` and `low` when `pending` or `not_requested`.

#### Scenario: Copyleft match
- **WHEN** a pending file's top match is licensed `GPL-2.0-only` (`STRONG_COPYLEFT`)
- **THEN** its finding has risk `high`

### Requirement: Bounded top-match lookups
The builder SHALL look up the top KB match of at most 100 pending files, at most 8 at a time. Files beyond the limit, and files whose lookup fails, MUST be reported without a top match. The pending files gate entry SHALL record how many files were looked up. A failed lookup MUST NOT fail the command.

#### Scenario: More pending files than the limit
- **WHEN** a scan has 250 pending files
- **THEN** 100 are looked up and 150 are reported without a top match, with risk `low`

### Requirement: Workbench links
Each finding SHALL link to the Workbench page where it is resolved when links are available: a pending file to that file in the audit view on Workbench 2026.1 or later and to the scan's pending list before that; policy warnings to the policy review page; vulnerabilities to the scan's vulnerability page; component approvals to the project's Components tab.

#### Scenario: Pending file on 2026.1
- **WHEN** a file is pending and Workbench is 2026.1 or later
- **THEN** its finding links to `<base>/nui/scans/<id>/audit/all?path=<base64 of the path, URL-encoded>`

### Requirement: CI detection
`auto` SHALL select the GitLab annotator when `GITLAB_CI` is `true` and the GitHub annotator when `GITHUB_ACTIONS` is `true`, checked in that order. A named target MUST run whether or not its CI is detected.

#### Scenario: Named target outside CI
- **WHEN** `--annotate gitlab` is given and `GITLAB_CI` is unset
- **THEN** the Code Quality file is written

### Requirement: GitLab annotator
The GitLab annotator SHALL write a CodeClimate JSON array to `--annotate-path`, defaulting to `fossid-code-quality.json`, with one entry per finding: `check_name` `fossid-<kind>`, `fingerprint` equal to the finding `id`, a description ending with the Workbench link, the message as `content.body`, and the finding's location, using path `.` and line 1 for a null location. An empty findings list MUST produce an empty array.

#### Scenario: Whole-scan finding
- **WHEN** a component approval finding has a null location
- **THEN** its entry has `location.path` `.` and `location.lines.begin` 1

### Requirement: GitLab severity
GitLab severity MUST be `blocker` for a blocking finding, and otherwise `critical`, `major`, `minor`, `info` and `info` for risk `critical`, `high`, `medium`, `low` and `info`.

#### Scenario: Blocking and advisory findings
- **WHEN** a pending file is blocking and a rejected component is not
- **THEN** the pending file's entry is `blocker` and the component's entry is `major`

### Requirement: GitHub annotator
The GitHub annotator SHALL print one workflow command per finding: `error` for a blocking finding, `warning` for risk `critical` or `high`, `notice` otherwise. It MUST set `file` and `line` from the finding's location, omit them for a null location, and apply GitHub's escaping to properties and message.

#### Scenario: Advisory copyleft file
- **WHEN** a pending file has risk `high` and is not blocking
- **THEN** a `warning` command with that file and line 1 is printed

### Requirement: GitHub annotation limit and summary
The GitHub annotator MUST print at most 10 commands per level, in findings order, then one notice giving how many findings were not shown. When `GITHUB_STEP_SUMMARY` is set, it SHALL append a markdown table of every finding to that file, with findings outside the change in their own section in `diff` mode.

#### Scenario: More than ten blocking findings
- **WHEN** 14 findings are blocking
- **THEN** 10 `error` commands are printed, followed by a notice that 4 more are in the step summary

### Requirement: Change detection
In `diff` mode the changed files SHALL be the paths `git diff --name-only --diff-filter=d <base> HEAD` lists in the working directory. The base MUST be `--diff-base` when given, and otherwise the one the selected annotator names for its CI. The agent MUST NOT fetch git history.

#### Scenario: Explicit base
- **WHEN** `--annotation-mode diff --diff-base origin/main` is given
- **THEN** the changed files are those between `origin/main` and `HEAD`

### Requirement: GitLab change base
The GitLab annotator SHALL treat a run as a change request when `CI_PIPELINE_SOURCE` is `merge_request_event`. Its base MUST be `HEAD^1` in a merged results pipeline and `CI_MERGE_REQUEST_DIFF_BASE_SHA` otherwise.

#### Scenario: GitLab merge request pipeline
- **WHEN** `CI_PIPELINE_SOURCE` is `merge_request_event` in a pipeline that is not merged results
- **THEN** the changed files are those between `CI_MERGE_REQUEST_DIFF_BASE_SHA` and `HEAD`

### Requirement: GitHub change base
The GitHub annotator SHALL treat a run as a change request when `GITHUB_EVENT_NAME` is `pull_request` or `pull_request_target`. Its base MUST be `HEAD^1` when `HEAD` is the pull request's merge commit, and the event's `pull_request.base.sha` otherwise.

#### Scenario: GitHub pull request merge commit
- **WHEN** `GITHUB_EVENT_NAME` is `pull_request` and `HEAD` is the pull request's merge commit
- **THEN** the changed files are those between `HEAD^1` and `HEAD`

### Requirement: Change recorded in results
In `diff` mode the gate results SHALL hold a `change` entry with its status (`ok`, `not_a_change_request` or `unavailable` with a reason), base, head and changed file count, and every finding SHALL have `in_change`: true when its location is a changed file, false otherwise, including a null location. Outside `diff` mode, or when no change was determined, `in_change` MUST be null.

#### Scenario: Component finding without location
- **WHEN** the change is determined and a rejected component has a null location
- **THEN** its finding has `in_change` false

### Requirement: Diff-scoped annotations
In `diff` mode with a determined change, annotators MUST annotate only findings with `in_change` true, and SHALL add one summary annotation at the whole-scan location for the rest, giving how many there are and how many are blocking, with the scan's Workbench link. The summary MUST be blocking when any finding it covers is blocking, and otherwise take their highest risk. Its fingerprint MUST be `outside-change`. With no findings outside the change, there MUST be no summary.

#### Scenario: Blocking file outside the change
- **WHEN** the only finding is a blocking pending file the merge request does not touch
- **THEN** the GitLab report holds one `blocker` entry at `.` saying 1 finding outside this change is blocking

### Requirement: Diff mode fallback
When the run is not a change request, git is unavailable, or the base is not in the clone, the change MUST be recorded with that status, a warning MUST be printed, and annotation MUST run as in `all` mode.

#### Scenario: Shallow clone
- **WHEN** `--annotation-mode diff` is given and the base commit is not in the clone
- **THEN** the command warns that the change could not be determined and annotates every finding

### Requirement: Path alignment warning
In `diff` mode, when findings have locations and none of their paths exists in the working directory, the command SHALL warn that finding paths may not match the repository.

#### Scenario: Scan of a subdirectory
- **WHEN** every pending path is relative to `src/` but the job runs at the repository root
- **THEN** the command warns that finding paths may not match the repository
