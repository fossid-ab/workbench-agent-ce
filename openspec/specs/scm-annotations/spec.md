# scm-annotations Specification

## Purpose
Show what `evaluate-gates` found in the CI system that runs it, or write it to a file for other tools. This is the collaboration surface for `services/annotators/`.

## Requirements

### Requirement: CI detection
`auto` SHALL run the first registered annotator whose CI is detected. A named target MUST run whether or not its CI is detected.

#### Scenario: Named target outside CI
- **WHEN** `--annotate github` is given and `GITHUB_ACTIONS` is unset
- **THEN** the workflow commands are printed

### Requirement: Gate notes
Every mode of an SCM annotator SHALL show the same gate notes, built from the gate entries alone, in gate order. There SHALL be one note for each gate that fails the job for any reason, could not be read, or found something to act on, except policy warnings: one per source, identified files first. A gate that found nothing, or only approved components, MUST NOT have a note. A note SHALL carry its gate's or source's summary and links, whether it fails the job, its risk, and an id stable across runs and modes.

#### Scenario: Pending files and two policy sources
- **WHEN** 300 files are pending and both identified files and dependencies have policy warnings
- **THEN** there are three notes: pending files, identified files with policy warnings, dependencies with policy warnings

#### Scenario: Unsupported gate fails the job
- **WHEN** `--fail-on-approval-status rejected` is given and Workbench does not support component approvals
- **THEN** there is one blocking note saying the gate is not supported on this Workbench version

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

### Requirement: GitHub SARIF
In `detailed` mode, the GitHub annotator SHALL also write SARIF 2.1.0 to `--annotation-file-path`, default `fossid-gate-results.sarif`: one result per finding with a location, with its rule, level `error`, risk as a property, file relative to `%SRCROOT%`, lines, and the finding's `id` as a partial fingerprint. Whole-scan findings MUST NOT be written to it. It SHALL hold at most 25,000 results, GitHub's limit for a run, highest risk first, and the command SHALL print how many were left out.

#### Scenario: Detailed run
- **WHEN** `--annotate github --annotation-mode detailed` is given with a pending snippet and a vulnerability group that both fail the job
- **THEN** the SARIF has one result, for the snippet's file and lines, and both gates get a workflow command

### Requirement: GitHub CI detection
The GitHub annotator SHALL detect its CI when `GITHUB_ACTIONS` is `true`.

#### Scenario: Auto in GitHub Actions
- **WHEN** `--annotate` is given and `GITHUB_ACTIONS` is `true`
- **THEN** the GitHub annotator runs

### Requirement: GitLab CI detection
The GitLab annotator SHALL detect its CI when `GITLAB_CI` is `true`. As a named target it MUST run whether or not GitLab CI is detected.

#### Scenario: Named target outside CI
- **WHEN** `--annotate gitlab` is given and `GITLAB_CI` is unset
- **THEN** the Code Quality file is written

### Requirement: GitLab detailed report
In `detailed` mode the GitLab annotator SHALL write a CodeClimate JSON array to `--annotation-file-path`, defaulting to `fossid-code-quality.json`: the entries of `summary` mode, then one entry per finding with `check_name` `fossid-<kind>`, `fingerprint` equal to the finding `id`, the message as `content.body`, and the finding's location with its begin line and, when known, its end line, using path `.` and line 1 for a null location. A finding whose `summary` is a note's summary MUST NOT get a second entry. With no notes and no findings it MUST be an empty array.

#### Scenario: Advisory and failing gates
- **WHEN** two files are pending with `--fail-on-pending`, and dependencies have policy warnings without `--fail-on-policy`
- **THEN** the report holds a pending files note, a policy note and two pending file entries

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
A gate note's GitLab severity MUST be `blocker` when it fails the job, and otherwise follow its risk. A finding's severity MUST follow its risk. Risk `critical`, `high`, `medium`, `low` and `info` SHALL map to `critical`, `major`, `minor`, `info` and `info`.

#### Scenario: Failing gate and its findings
- **WHEN** `--fail-on-vuln-severity high` is set and components have critical and high vulnerabilities
- **THEN** the gate's note is `blocker`, and the two findings are `critical` and `major`

### Requirement: SARIF results for dependency parts
SARIF SHALL have one result per part of a finding, at the part's location and with the part's id as fingerprint, beside those of findings with a location. Parts MUST count towards the limit on results.

#### Scenario: Two vulnerable dependencies
- **WHEN** a high severity finding has two parts
- **THEN** the SARIF has two results with rule `vulnerability/high`, each at its manifest

### Requirement: SARIF security severity
Vulnerability rules in SARIF SHALL have the `security` tag and a `security-severity` in GitHub's range for their severity. Other rules MUST NOT have either.

#### Scenario: High vulnerabilities and pending files
- **WHEN** the SARIF has the rules `vulnerability/high` and `pending-identification/file`
- **THEN** only `vulnerability/high` has a `security-severity`, between 7 and 9

### Requirement: Message and link
Annotators SHALL show a note's or finding's `summary` and then its `action`, without texts of their own for what was found or what to do. Where the SCM renders links, an action that names Workbench SHALL be the link to its Workbench page; any other action SHALL be followed by a `View in Workbench` link. In plain text, the URL SHALL follow the action. Without a link, the text MUST stand alone.

#### Scenario: Linked action
- **WHEN** a pending file is written where links are rendered
- **THEN** `Review it in Workbench` links to that file in Workbench and the URL is not shown

#### Scenario: Plain text
- **WHEN** the pending files note is printed as a GitHub workflow command
- **THEN** its message is `4 files have matches to review. Review them in Workbench.` followed by the URL

#### Scenario: Action outside Workbench
- **WHEN** a rejected component is written where links are rendered
- **THEN** the text ends with `Remove or replace it.` and a `View in Workbench` link
