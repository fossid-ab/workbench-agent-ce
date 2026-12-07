# Spec Delta

## ADDED Requirements

### Requirement: GitLab Code Quality report
With `--gitlab-code-quality PATH` or `--gitlab-code-quality-fast PATH`, the command SHALL write a GitLab Code Quality JSON array to PATH after the gate summary, whether the gates pass or fail. The two flags MUST NOT be given together. Without either flag it MUST NOT write a report or look up KB matches. Gate results, exit codes and console gate output MUST be the same with or without the flags. A pre-flight failure MUST NOT write a report.

#### Scenario: Gates fail and a report is requested
- **WHEN** a file is pending, `--fail-on-pending` is set, and `--gitlab-code-quality-fast` names a path
- **THEN** the command returns false and writes the report

#### Scenario: Both flags
- **WHEN** `--gitlab-code-quality a.json --gitlab-code-quality-fast b.json` is given
- **THEN** argument parsing fails with exit code 2

#### Scenario: Pre-flight fails
- **WHEN** the pre-flight wait fails
- **THEN** the command returns false and writes no report

### Requirement: GitLab component is optional
The report MUST be written by the `workbench_agent.gitlab` component, imported only when a report is requested. When that component is not installed, the command without GitLab flags MUST work as before, and either GitLab flag MUST fail validation with exit code 2 and an error naming the flag and saying the GitLab component is not included in this build, before any Workbench call.

#### Scenario: Build without the GitLab component
- **WHEN** `workbench_agent.gitlab` is not installed and `--gitlab-code-quality` is given
- **THEN** the command exits with code 2 and says `--gitlab-code-quality` needs the GitLab component, which is not included in this build

#### Scenario: Gates only, without the component
- **WHEN** `workbench_agent.gitlab` is not installed and no GitLab flag is given
- **THEN** the gates run as before

### Requirement: Report built from the gate results
The report MUST hold one finding per file the pending-files gate found, located at that file, and, when the policy gate found warnings, one finding for them located at `.`, reading "FossID Policy Warnings: N warnings" and the policy review link. A clean scan MUST produce an empty array. When the pending-files or policy read failed, the command MUST NOT write the report and MUST print a warning. Fingerprints MUST be stable across runs and MUST NOT depend on the finding text or severity.

#### Scenario: Pending and policy findings
- **WHEN** a file is pending and the scan has 3 policy warnings
- **THEN** the report holds a finding at that file and one at `.` reading "FossID Policy Warnings: 3 warnings"

#### Scenario: Read error
- **WHEN** the policy warnings cannot be read and a report is requested
- **THEN** no report is written and a warning says why

### Requirement: Workbench links in report findings
When Workbench links are available, each finding's description MUST end with the Workbench page where it is resolved.

#### Scenario: Pending file on Workbench 2026.1 or later
- **WHEN** a file is pending and Workbench is 2026.1 or later
- **THEN** its finding links to that file in the audit view: `<base>/nui/scans/<id>/audit/all?path=<base64 of the path, URL-encoded>`

#### Scenario: Pending file before Workbench 2026.1
- **WHEN** a file is pending and Workbench is older than 2026.1
- **THEN** its finding links to the scan's pending list

### Requirement: License-graded report
With `--gitlab-code-quality`, the command SHALL fetch each pending file's KB matches and add the first one, with its file and component licenses, to that file's finding. The finding MUST be `critical` when either license's category is `STRONG_COPYLEFT` or `WEAK_COPYLEFT`, and `minor` otherwise. A file whose matches cannot be fetched MUST be reported `minor` without a match. The policy finding MUST be `major`.

#### Scenario: Copyleft match
- **WHEN** a pending file's top match is licensed GPL-2.0-only (`STRONG_COPYLEFT`)
- **THEN** that file's finding is `critical` and names the match and its license

#### Scenario: Permissive or no match
- **WHEN** a pending file's top match is licensed MIT (`PERMISSIVE`), or it has none
- **THEN** that file's finding is `minor`

### Requirement: Fast report
With `--gitlab-code-quality-fast`, the command MUST NOT fetch KB matches or make any Workbench call beyond the gates' own. Pending-file and policy findings MUST be `major`.

#### Scenario: No extra calls
- **WHEN** `--gitlab-code-quality-fast` is given and files are pending
- **THEN** no KB matches are fetched, pending files and policy warnings are read once, and each pending file's finding is `major`
