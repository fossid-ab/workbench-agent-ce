# scm-annotation-github Specification

## Purpose
Show the gates as GitHub Actions annotations and in the step summary. Callers MUST follow `scm-annotations`. This is the collaboration surface for `services/annotators/github.py`.

## Requirements

### Requirement: GitHub annotate target
`--annotate` SHALL accept `github`, which runs the GitHub annotator whether or not GitHub Actions is detected.

#### Scenario: Named GitHub target
- **WHEN** `--annotate github` is given outside GitHub Actions
- **THEN** the GitHub annotator prints its workflow commands

### Requirement: GitHub CI detection
The GitHub annotator SHALL detect its CI when `GITHUB_ACTIONS` is `true`.

#### Scenario: Auto in GitHub Actions
- **WHEN** `--annotate` is given and `GITHUB_ACTIONS` is `true`
- **THEN** the GitHub annotator runs

### Requirement: GitHub annotator
In every mode, the GitHub annotator SHALL print one workflow command per gate note, in order and without `file` or `line`: `error` when the note is blocking, `warning` otherwise. The title SHALL be `FossID: ` and the note's title, which names the gate and adds `gate failed` when blocking. The message SHALL be the note's summary followed by each of its links with its label. GitHub's escaping MUST apply to properties and message.

#### Scenario: Failed pending files gate
- **WHEN** 300 files are pending and `--fail-on-pending` is set
- **THEN** one `error` command titled `FossID: Pending files gate failed` is printed for them

#### Scenario: Text with a newline
- **WHEN** a gate's summary contains a newline followed by `::error::`
- **THEN** the command is printed on one line, with the newline escaped

### Requirement: GitHub policy annotations
The GitHub annotator SHALL print one workflow command per policy note, identified files first, titled with the source, with its summary and links. A policy gate that could not be read SHALL be one command.

#### Scenario: Files and dependencies
- **WHEN** 51 identified files and 522 dependencies have policy warnings and `--fail-on-policy` is set
- **THEN** two `error` commands are printed, `FossID: Identified files with policy warnings` first, each linking to its Workbench tab

### Requirement: GitHub step summary
When `GITHUB_STEP_SUMMARY` is set, the GitHub annotator SHALL append to that file the overall result and each gate's result and summary, with the vulnerabilities gate's counted and VEX-suppressed CVEs. In `detailed` mode it SHALL add a table of the findings with their risk, title, summary, location and Workbench link, stopping before 1,000,000 bytes with a line pointing to Workbench.

#### Scenario: Summary mode
- **WHEN** the vulnerability gate fails in `summary` mode
- **THEN** the step summary shows the run as failed and the gate's summary, and lists no findings

#### Scenario: Detailed mode
- **WHEN** the vulnerability gate fails in `detailed` mode
- **THEN** the step summary also lists the severity groups that fail it
