# Spec Delta

## ADDED Requirements

### Requirement: GitLab CI detection
The GitLab annotator SHALL detect its CI when `GITLAB_CI` is `true`. As a named target it MUST run whether or not GitLab CI is detected.

#### Scenario: Named target outside CI
- **WHEN** `--annotate gitlab` is given and `GITLAB_CI` is unset
- **THEN** the Code Quality file is written

### Requirement: GitLab detailed report
In `detailed` mode the GitLab annotator SHALL write a CodeClimate JSON array to `--annotation-file-path`, defaulting to `fossid-code-quality.json`, with one entry per finding: `check_name` `fossid-<kind>`, `fingerprint` equal to the finding `id`, the message as `content.body`, and the finding's location with its begin line and, when known, its end line, using path `.` and line 1 for a null location. An empty findings list MUST produce an empty array.

#### Scenario: Whole-scan finding
- **WHEN** a component approval finding has a null location
- **THEN** its entry has `location.path` `.` and `location.lines.begin` 1

### Requirement: GitLab summary report
In `summary` mode, the default, the GitLab annotator SHALL write one entry per gate note to the same default path, at `.` line 1: `check_name` `fossid-<gate>`, `fingerprint` the note's id, `description` the note's summary followed by its first link's URL, `content.body` the summary and every link, and severity from the note's blocking flag and risk. It MUST NOT need lookups beyond the gates' own reads.

#### Scenario: Pending files and policy
- **WHEN** `--annotate gitlab` runs with pending files and policy warnings in identified files and dependencies, without `--annotation-mode`
- **THEN** the report holds three entries at `.` line 1, and no top match is looked up

### Requirement: GitLab description
In `detailed` mode, each entry's `description` SHALL be the finding's plain-text `summary`, followed by the URL of its first Workbench link when it has one.

#### Scenario: Pending snippet
- **WHEN** a pending snippet finding has a summary and a Workbench link
- **THEN** its entry's description is the summary followed by the link's URL

### Requirement: GitLab severity
GitLab severity MUST be `blocker` for a blocking finding or note, and otherwise `critical`, `major`, `minor`, `info` and `info` for risk `critical`, `high`, `medium`, `low` and `info`.

#### Scenario: Blocking and advisory findings
- **WHEN** a pending file is blocking and a rejected component is not
- **THEN** the pending file's entry is `blocker` and the component's entry is `major`
