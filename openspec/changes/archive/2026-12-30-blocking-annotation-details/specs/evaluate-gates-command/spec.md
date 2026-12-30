# Spec Delta

## MODIFIED Requirements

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

## ADDED Requirements

### Requirement: No gate can fail the job
When details are asked for, by `--annotation-mode detailed` or a target that has only details, and no `--fail-on-*` option is given, the command SHALL print that there are no details because no gate can fail the job, and SHALL still run the annotator.

#### Scenario: Detailed without fail options
- **WHEN** `--annotate gitlab --annotation-mode detailed` is given without any `--fail-on-*` option
- **THEN** the command prints the notice and the report holds the gate notes only

### Requirement: Details never cost the summary
When building or fetching details fails, the command MUST print a warning, MUST annotate as in `summary` mode, and MUST NOT change its return value. It MUST NOT write a SARIF file then, since code scanning would take one without results to mean that everything is fixed.

#### Scenario: Unexpected error in a finding
- **WHEN** building a vulnerability finding raises an error in `detailed` mode
- **THEN** the command warns and the GitHub annotator still prints one workflow command per gate note
