# Spec Delta

## ADDED Requirements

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

### Requirement: Annotator output path
`--annotation-file-path PATH` SHALL set the output file of an annotator that writes one in the chosen mode, instead of its default path. It MUST be a usage error without `--annotate`. An annotator that writes no file in that mode MUST ignore it.

#### Scenario: Path without annotate
- **WHEN** `--annotation-file-path out.json` is given without `--annotate`
- **THEN** the command exits with code 2

### Requirement: Annotation mode
`--annotation-mode` SHALL take `summary` or `detailed`, default `summary`, and MUST be a usage error without `--annotate`. In `summary` mode the command MUST NOT look up top matches. `detailed` mode SHALL look them up. An annotator without the mode SHALL use its first mode, deciding the lookups, and print a warning when the mode was given.

#### Scenario: Default summary mode
- **WHEN** `--annotate github` is given with pending files
- **THEN** no top match is looked up

#### Scenario: Mode without annotate
- **WHEN** `--annotation-mode detailed` is given without `--annotate`
- **THEN** the command exits with code 2

#### Scenario: Mode the annotator lacks
- **WHEN** an annotator supports only `summary` and `--annotation-mode detailed` is given
- **THEN** it runs in `summary` mode after a warning

### Requirement: Annotation never changes the gate result
`auto` detecting no supported CI, or an annotator error, MUST print a warning naming what was skipped and MUST NOT change the command's return value.

#### Scenario: No CI detected
- **WHEN** `--annotate` is given, the gates pass, and no supported CI is detected
- **THEN** the command warns that no annotator ran and returns true

#### Scenario: Unwritable results path
- **WHEN** `--annotate json --annotation-file-path` names a path that cannot be written
- **THEN** the command warns and returns the gates' result

### Requirement: GitHub annotate target
`--annotate` SHALL accept `github`, which runs the GitHub annotator whether or not GitHub Actions is detected.

#### Scenario: Named GitHub target
- **WHEN** `--annotate github` is given outside GitHub Actions
- **THEN** the GitHub annotator prints its workflow commands

### Requirement: File targets
`--annotate` SHALL accept `json` and `sarif`, which write a file whether or not a CI is detected; `auto` MUST NOT select them. `json` SHALL write the gate results JSON to `--annotation-file-path`, default `fossid-gate-results.json`, with top matches in `detailed` mode only. `sarif` SHALL write SARIF to `--annotation-file-path`, default `fossid-gate-results.sarif`, and support only `detailed`.

#### Scenario: Detailed JSON
- **WHEN** `--annotate json --annotation-mode detailed` is given with a pending file
- **THEN** `fossid-gate-results.json` holds the file's top match

#### Scenario: SARIF alone
- **WHEN** `--annotate sarif` is given without `--annotation-mode`
- **THEN** `fossid-gate-results.sarif` is written in `detailed` mode without a warning, and no JSON is written
