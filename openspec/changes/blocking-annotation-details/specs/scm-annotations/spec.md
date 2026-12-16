# Spec Delta

## MODIFIED Requirements

### Requirement: Gate notes
Every mode of an SCM annotator SHALL show the same gate notes, built from the gate entries alone, in gate order. There SHALL be one note for each gate that fails the job for any reason, could not be read, or found something to act on, except policy warnings: one per source, identified files first. A gate that found nothing, or only approved components, MUST NOT have a note. A note SHALL carry its gate's or source's summary and links, whether it fails the job, its risk, and an id stable across runs and modes.

#### Scenario: Pending files and two policy sources
- **WHEN** 300 files are pending and both identified files and dependencies have policy warnings
- **THEN** there are three notes: pending files, identified files with policy warnings, dependencies with policy warnings

#### Scenario: Unsupported gate fails the job
- **WHEN** `--fail-on-approval-status rejected` is given and Workbench does not support component approvals
- **THEN** there is one blocking note saying the gate is not supported on this Workbench version

### Requirement: GitHub policy annotations
The GitHub annotator SHALL print one workflow command per policy note, identified files first, titled with the source, with its summary and links. A policy gate that could not be read SHALL be one command.

#### Scenario: Files and dependencies
- **WHEN** 51 identified files and 522 dependencies have policy warnings and `--fail-on-policy` is set
- **THEN** two `error` commands are printed, `FossID: Identified files with policy warnings` first, each linking to its Workbench tab

### Requirement: GitHub step summary
When `GITHUB_STEP_SUMMARY` is set, the GitHub annotator SHALL append to that file the overall result and each gate's result and summary. In `detailed` mode it SHALL add a table of the findings with their risk, title, summary, location and Workbench link, stopping before 1,000,000 bytes with a line pointing to Workbench.

#### Scenario: Summary mode
- **WHEN** the vulnerability gate fails in `summary` mode
- **THEN** the step summary shows the run as failed and the gate's summary, and lists no findings

#### Scenario: Detailed mode
- **WHEN** the vulnerability gate fails in `detailed` mode
- **THEN** the step summary also lists the severity groups that fail it

### Requirement: GitLab detailed report
In `detailed` mode the GitLab annotator SHALL write a CodeClimate JSON array to `--annotation-file-path`, defaulting to `fossid-code-quality.json`: the entries of `summary` mode, then one entry per finding with `check_name` `fossid-<kind>`, `fingerprint` equal to the finding `id`, the message as `content.body`, and the finding's location with its begin line and, when known, its end line, using path `.` and line 1 for a null location. With no notes and no findings it MUST be an empty array.

#### Scenario: Advisory and failing gates
- **WHEN** two files are pending with `--fail-on-pending`, and dependencies have policy warnings without `--fail-on-policy`
- **THEN** the report holds a pending files note, a policy note and two pending file entries

#### Scenario: Whole-scan finding
- **WHEN** a component approval finding has a null location
- **THEN** its entry has `location.path` `.` and `location.lines.begin` 1

### Requirement: GitLab severity
A gate note's GitLab severity MUST be `blocker` when it fails the job, and otherwise follow its risk. A finding's severity MUST follow its risk. Risk `critical`, `high`, `medium`, `low` and `info` SHALL map to `critical`, `major`, `minor`, `info` and `info`.

#### Scenario: Failing gate and its findings
- **WHEN** `--fail-on-vuln-severity high` is set and components have critical and high vulnerabilities
- **THEN** the gate's note is `blocker`, and the two findings are `critical` and `major`
