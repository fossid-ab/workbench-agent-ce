# scm-annotations Specification

## Purpose
Show what `evaluate-gates` found in the CI system that runs it, or write it to a file for other tools. This is the collaboration surface for `services/annotators/`.

## Requirements

### Requirement: Opt-in annotation
`--annotate` SHALL take an optional target: `auto` or a registered annotator's name; given without a value it MUST mean `auto`. Any other value MUST be a usage error. Without `--annotate`, the command MUST NOT run an annotator. A target SHALL write only its own output.

#### Scenario: Bare flag
- **WHEN** `--annotate` is given without a value and `GITHUB_ACTIONS` is `true`
- **THEN** the GitHub annotator runs

#### Scenario: No JSON unless asked for
- **WHEN** `--annotate github` is given
- **THEN** no gate results JSON is written

#### Scenario: Unknown target
- **WHEN** `--annotate jira` is given
- **THEN** argument parsing fails with exit code 2

### Requirement: CI detection
`auto` SHALL run the first registered annotator whose CI is detected. A named target MUST run whether or not its CI is detected.

#### Scenario: Named target outside CI
- **WHEN** `--annotate github` is given and `GITHUB_ACTIONS` is unset
- **THEN** the workflow commands are printed

### Requirement: Annotation mode
`--annotation-mode` SHALL take `summary` or `detailed`, default `summary`, and MUST be a usage error without `--annotate`. `summary` mode MUST make no Workbench calls beyond the gates' own. `detailed` mode SHALL add the findings that fail the job, and MUST make extra Workbench calls only for gates that fail. An annotator without the mode SHALL use its first mode, deciding the lookups, and print a warning when the mode was given.

#### Scenario: Default summary mode
- **WHEN** `--annotate github` is given with pending files and `--fail-on-pending`
- **THEN** no top match is looked up

#### Scenario: Gate that cannot fail the job
- **WHEN** files are pending, `--fail-on-pending` is not set, and `--annotate --annotation-mode detailed` is given
- **THEN** no top match is looked up and no pending file is listed

#### Scenario: Mode without annotate
- **WHEN** `--annotation-mode detailed` is given without `--annotate`
- **THEN** the command exits with code 2

#### Scenario: Mode the annotator lacks
- **WHEN** an annotator supports only `summary` and `--annotation-mode detailed` is given
- **THEN** it runs in `summary` mode after a warning

### Requirement: Annotator output path
`--annotation-file-path PATH` SHALL set the output file of an annotator that writes one in the chosen mode, instead of its default path. It MUST be a usage error without `--annotate`. An annotator that writes no file in that mode MUST ignore it.

#### Scenario: Path without annotate
- **WHEN** `--annotation-file-path out.json` is given without `--annotate`
- **THEN** the command exits with code 2

### Requirement: File targets
`--annotate` SHALL accept `json` and `sarif`, which write a file whether or not a CI is detected; `auto` MUST NOT select them. `json` SHALL write the gate results JSON to `--annotation-file-path`, default `fossid-gate-results.json`, with findings in `detailed` mode only. `sarif` SHALL write SARIF to `--annotation-file-path`, default `fossid-gate-results.sarif`, and support only `detailed`.

#### Scenario: Summary JSON
- **WHEN** `--annotate json` is given with a pending file and `--fail-on-pending`
- **THEN** `fossid-gate-results.json` holds the pending files gate with its count and an empty findings list

#### Scenario: Detailed JSON
- **WHEN** `--annotation-mode detailed` is added
- **THEN** it also holds the file's finding with its top match

#### Scenario: SARIF alone
- **WHEN** `--annotate sarif` is given without `--annotation-mode`
- **THEN** `fossid-gate-results.sarif` is written in `detailed` mode without a warning, and no JSON is written

### Requirement: Gate notes
Every mode of an SCM annotator SHALL show the same gate notes, built from the gate entries alone, in gate order. There SHALL be one note for each gate that fails the job for any reason, could not be read, or found something to act on, except policy warnings: one per source, identified files first. A gate that found nothing, or only approved components, MUST NOT have a note.

#### Scenario: Pending files and two policy sources
- **WHEN** 300 files are pending and both identified files and dependencies have policy warnings
- **THEN** there are three notes: pending files, identified files with policy warnings, dependencies with policy warnings

#### Scenario: Unsupported gate fails the job
- **WHEN** `--fail-on-approval-status rejected` is given and Workbench does not support component approvals
- **THEN** there is one blocking note saying the gate is not supported on this Workbench version

### Requirement: Note for a gate without a scan
A gate that was not checked because its scan never ran SHALL have a note only when its `--fail-on-*` option was given. The note MUST NOT be blocking.

#### Scenario: Pending files without a KB scan
- **WHEN** only dependency analysis has run, and `--annotate gitlab --fail-on-pending` is given
- **THEN** the report has one entry for pending files, which is not a blocker, and says that no KB scan has run

### Requirement: Content of a gate note
A note SHALL carry its gate's or source's summary, action and links, whether it fails the job, its risk, and an id stable across runs and modes.

#### Scenario: Same note in both modes
- **WHEN** the same scan is annotated in `summary` and in `detailed` mode
- **THEN** its notes have the same ids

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

### Requirement: No gate can fail the job
When details are asked for, by `--annotation-mode detailed` or a target that has only details, and no `--fail-on-*` option is given, the command SHALL print that there are no details because no gate can fail the job, and SHALL still run the annotator.

#### Scenario: Detailed without fail options
- **WHEN** `--annotate gitlab --annotation-mode detailed` is given without any `--fail-on-*` option
- **THEN** the command prints the notice and the report holds the gate notes only

### Requirement: Annotation never changes the gate result
`auto` detecting no supported CI, or an annotator error, MUST print a warning naming what was skipped and MUST NOT change the command's return value.

#### Scenario: No CI detected
- **WHEN** `--annotate` is given, the gates pass, and no supported CI is detected
- **THEN** the command warns that no annotator ran and returns true

#### Scenario: Unwritable results path
- **WHEN** `--annotate json --annotation-file-path` names a path that cannot be written
- **THEN** the command warns and returns the gates' result

### Requirement: Details never cost the summary
When building or fetching details fails, the command MUST print a warning, MUST annotate as in `summary` mode, and MUST NOT change its return value. It MUST NOT write a SARIF file then, since code scanning would take one without results to mean that everything is fixed.

#### Scenario: Unexpected error in a finding
- **WHEN** building a vulnerability finding raises an error in `detailed` mode
- **THEN** the command warns and the GitHub annotator still prints one workflow command per gate note
