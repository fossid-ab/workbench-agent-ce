# Spec Delta

## ADDED Requirements

### Requirement: GitHub annotator
The GitHub annotator SHALL print one workflow command per finding: `error` for a blocking finding, `warning` for risk `critical` or `high`, `notice` otherwise. It MUST set `file`, `line` and, when the finding has an end line, `endLine` from the finding's location, omit them for a null location, and apply GitHub's escaping to properties and message.

#### Scenario: Advisory copyleft file
- **WHEN** a pending file has risk `high` and is not blocking
- **THEN** a `warning` command with that file and line 1 is printed

### Requirement: GitHub annotation limit and summary
The GitHub annotator MUST print at most 10 commands per level, in findings order, then one notice giving how many findings were not shown. When `GITHUB_STEP_SUMMARY` is set, it SHALL append a markdown table of every finding to that file.

#### Scenario: More than ten blocking findings
- **WHEN** 14 findings are blocking
- **THEN** 10 `error` commands are printed, followed by a notice that 4 more are in the step summary

### Requirement: GitHub CI detection
The GitHub annotator SHALL detect its CI when `GITHUB_ACTIONS` is `true`, and SHALL be registered after the GitLab annotator.

#### Scenario: Auto in GitHub Actions
- **WHEN** `--annotate` is given, `GITHUB_ACTIONS` is `true` and `GITLAB_CI` is unset
- **THEN** the GitHub annotator runs
