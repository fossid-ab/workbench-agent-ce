# Spec Delta

## ADDED Requirements

### Requirement: CI detection
`auto` SHALL run the first registered annotator whose CI is detected; the GitLab annotator detects `GITLAB_CI` equal to `true`. A named target MUST run whether or not its CI is detected.

#### Scenario: Named target outside CI
- **WHEN** `--annotate gitlab` is given and `GITLAB_CI` is unset
- **THEN** the Code Quality file is written

### Requirement: GitLab annotator
The GitLab annotator SHALL write a CodeClimate JSON array to `--annotate-path`, defaulting to `fossid-code-quality.json`, with one entry per finding: `check_name` `fossid-<kind>`, `fingerprint` equal to the finding `id`, the message as `content.body`, and the finding's location with its begin line and, when known, its end line, using path `.` and line 1 for a null location. An empty findings list MUST produce an empty array.

#### Scenario: Whole-scan finding
- **WHEN** a component approval finding has a null location
- **THEN** its entry has `location.path` `.` and `location.lines.begin` 1

### Requirement: GitLab description
Each entry's `description` SHALL be the finding's plain-text `summary`, followed by the URL of its first Workbench link when it has one.

#### Scenario: Pending snippet
- **WHEN** a pending snippet finding has a summary and a Workbench link
- **THEN** its entry's description is the summary followed by the link's URL

### Requirement: GitLab severity
GitLab severity MUST be `blocker` for a blocking finding, and otherwise `critical`, `major`, `minor`, `info` and `info` for risk `critical`, `high`, `medium`, `low` and `info`.

#### Scenario: Blocking and advisory findings
- **WHEN** a pending file is blocking and a rejected component is not
- **THEN** the pending file's entry is `blocker` and the component's entry is `major`
