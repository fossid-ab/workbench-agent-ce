# scm-annotation-gitlab Specification

## Purpose
Write the gates as a GitLab Code Quality report. Callers MUST follow `scm-annotations`. This is the collaboration surface for `services/annotators/gitlab.py`.

## Requirements

### Requirement: GitLab annotate target
`--annotate` SHALL accept `gitlab`, which runs the GitLab annotator whether or not GitLab CI is detected, writing to `--annotation-file-path` when given.

#### Scenario: Bare flag in GitLab CI
- **WHEN** `--annotate` is given without a value and `GITLAB_CI` is `true`
- **THEN** the GitLab annotator writes `fossid-code-quality.json`

#### Scenario: Output path
- **WHEN** `--annotate gitlab --annotation-file-path cq.json` is given
- **THEN** the Code Quality report is written to `cq.json`

### Requirement: GitLab CI detection
The GitLab annotator SHALL detect its CI when `GITLAB_CI` is `true`. As a named target it MUST run whether or not GitLab CI is detected.

#### Scenario: Named target outside CI
- **WHEN** `--annotate gitlab` is given and `GITLAB_CI` is unset
- **THEN** the Code Quality file is written

### Requirement: GitLab summary report
In `summary` mode, the default, the GitLab annotator SHALL write one entry per gate note to the same default path, at `.` line 1: `check_name` `fossid-<gate>`, `fingerprint` the note's id, `description` the note's summary followed by its first link's URL, `content.body` the summary and every link, and severity from the note's blocking flag and risk. It MUST NOT need lookups beyond the gates' own reads.

#### Scenario: Pending files and policy
- **WHEN** `--annotate gitlab` runs with pending files and policy warnings in identified files and dependencies, without `--annotation-mode`
- **THEN** the report holds three entries at `.` line 1, and no top match is looked up

### Requirement: GitLab detailed report
In `detailed` mode the GitLab annotator SHALL write a CodeClimate JSON array to `--annotation-file-path`, defaulting to `fossid-code-quality.json`: the entries of `summary` mode, then one entry per finding with `check_name` `fossid-<kind>`, `fingerprint` equal to the finding `id`, the message as `content.body`, and the finding's location with its begin line and, when known, its end line, using path `.` and line 1 for a null location.

#### Scenario: Advisory and failing gates
- **WHEN** two files are pending with `--fail-on-pending`, and dependencies have policy warnings without `--fail-on-policy`
- **THEN** the report holds a pending files note, a policy note and two pending file entries

#### Scenario: Whole-scan finding
- **WHEN** a component approval finding has a null location
- **THEN** its entry has `location.path` `.` and `location.lines.begin` 1

### Requirement: GitLab entries are not repeated
A finding whose `summary` is a note's summary MUST NOT get a second entry. With no notes and no findings it MUST be an empty array.

#### Scenario: Nothing found
- **WHEN** no gate found anything
- **THEN** the report is an empty array

### Requirement: GitLab description
In `detailed` mode, each entry's `description` SHALL be the finding's plain-text `summary`, followed by the URL of its first Workbench link when it has one.

#### Scenario: Pending snippet
- **WHEN** a pending snippet finding has a summary and a Workbench link
- **THEN** its entry's description is the summary followed by the link's URL

### Requirement: GitLab severity
A gate note's GitLab severity MUST be `blocker` when it fails the job, and otherwise follow its risk. A finding's severity MUST follow its risk. Risk `critical`, `high`, `medium`, `low` and `info` SHALL map to `critical`, `major`, `minor`, `info` and `info`.

#### Scenario: Failing gate and its findings
- **WHEN** `--fail-on-vuln-severity high` is set and components have critical and high vulnerabilities
- **THEN** the gate's note is `blocker`, and the two findings are `critical` and `major`
