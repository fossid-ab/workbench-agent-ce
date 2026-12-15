# Spec Delta

## ADDED Requirements

### Requirement: CI detection
`auto` SHALL run the first registered annotator whose CI is detected. A named target MUST run whether or not its CI is detected.

#### Scenario: Named target outside CI
- **WHEN** `--annotate github` is given and `GITHUB_ACTIONS` is unset
- **THEN** the workflow commands are printed

### Requirement: Gate notes
`summary` mode SHALL show the same gate notes in every SCM: one per gate with findings, in gate order, except policy warnings, one per source finding (identified files first). A gate that could not be read SHALL be one note with the check error's title. A note SHALL carry its gate's summary and links, whether any of its findings is blocking, their highest risk, and an id stable across runs: the gate's fingerprint, or the policy finding's `id`.

#### Scenario: Pending files and two policy sources
- **WHEN** 300 files are pending and both identified files and dependencies have policy warnings
- **THEN** there are three notes: pending files, identified files with policy warnings, dependencies with policy warnings

### Requirement: GitHub annotator
In every mode, the GitHub annotator SHALL print one workflow command per gate note, in order and without `file` or `line`: `error` when the note is blocking, `warning` otherwise. The title SHALL be `FossID: ` and the note's title, which names the gate and adds `gate failed` when blocking. The message SHALL be the note's summary followed by each of its links with its label. GitHub's escaping MUST apply to properties and message.

#### Scenario: Failed pending files gate
- **WHEN** 300 files are pending and `--fail-on-pending` is set
- **THEN** one `error` command titled `FossID: Pending files gate failed` is printed for them

#### Scenario: Text with a newline
- **WHEN** a gate's summary contains a newline followed by `::error::`
- **THEN** the command is printed on one line, with the newline escaped

### Requirement: GitHub policy annotations
The GitHub annotator SHALL print one workflow command per policy warning finding instead of one for the gate, identified files first, titled with the finding's title, with its summary and links. A policy check error SHALL stay one gate command.

#### Scenario: Files and dependencies
- **WHEN** 51 identified files and 522 dependencies have policy warnings and `--fail-on-policy` is set
- **THEN** two `error` commands are printed, `FossID: Identified files with policy warnings` first, each linking to its Workbench tab

### Requirement: GitHub step summary
When `GITHUB_STEP_SUMMARY` is set, the GitHub annotator SHALL append to that file the overall result, each gate's result, and a table of every finding with whether it fails the job, its risk, title, summary, location and Workbench link, stopping before 1,000,000 bytes with a line pointing to the gate results JSON.

#### Scenario: Summary of a failed run
- **WHEN** the vulnerability gate fails and `GITHUB_STEP_SUMMARY` is set
- **THEN** the step summary shows the run as failed and lists every finding

### Requirement: GitHub SARIF
In `detailed` mode, the GitHub annotator SHALL also write SARIF 2.1.0 to `--annotate-path`, default `fossid-gate-results.sarif`: one result per finding with a location, with its rule, level (`error` when blocking, `warning` for risk `critical` or `high`, else `note`), file relative to `%SRCROOT%`, lines, and the finding's `id` as a partial fingerprint. Whole-scan findings MUST NOT be written to it.

#### Scenario: Detailed run
- **WHEN** `--annotate github --annotation-mode detailed` is given with a pending snippet and a vulnerability group
- **THEN** the SARIF has one result, for the snippet's file and lines, and both gates get a workflow command

### Requirement: GitHub CI detection
The GitHub annotator SHALL detect its CI when `GITHUB_ACTIONS` is `true`.

#### Scenario: Auto in GitHub Actions
- **WHEN** `--annotate` is given and `GITHUB_ACTIONS` is `true`
- **THEN** the GitHub annotator runs
