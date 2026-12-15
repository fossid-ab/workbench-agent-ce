# Spec Delta

## ADDED Requirements

### Requirement: Opt-in annotation
`--annotate` SHALL take an optional target: `auto` or a registered annotator's name; given without a value it MUST mean `auto`. Any other value MUST be a usage error. Without `--annotate`, the command MUST NOT run an annotator. With `--annotate`, the command SHALL write the gate results JSON first, to `--gate-result-save-path` when given and to `fossid-gate-results.json` in the working directory otherwise, and then run the annotator on the same results.

#### Scenario: Bare flag
- **WHEN** `--annotate` is given without a value and `GITHUB_ACTIONS` is `true`
- **THEN** the GitHub annotator runs

#### Scenario: Default results path
- **WHEN** `--annotate github` is given without `--gate-result-save-path`
- **THEN** `fossid-gate-results.json` is written before the GitHub annotator runs

#### Scenario: Unknown target
- **WHEN** `--annotate jira` is given
- **THEN** argument parsing fails with exit code 2

### Requirement: Annotator output path
`--annotate-path PATH` SHALL set the output file of an annotator that writes one in the chosen mode, instead of its default path. It MUST be a usage error without `--annotate`. An annotator that writes no file in that mode MUST ignore it.

#### Scenario: Path without annotate
- **WHEN** `--annotate-path out.json` is given without `--annotate`
- **THEN** the command exits with code 2

### Requirement: Annotation mode
`--annotation-mode` SHALL take `summary` or `detailed`, default `summary`, and MUST be a usage error without `--annotate`. In `summary` mode the command MUST NOT look up top matches. `--gate-result-save-path` without `--annotate`, and `detailed` mode, SHALL look them up. An annotator without the mode SHALL use its first mode, deciding the lookups, and print a warning when the mode was given.

#### Scenario: Default summary mode
- **WHEN** `--annotate github` is given with pending files
- **THEN** no top match is looked up and the JSON has `top_matches_looked_up` 0

#### Scenario: Mode without annotate
- **WHEN** `--annotation-mode detailed` is given without `--annotate`
- **THEN** the command exits with code 2

#### Scenario: Mode the annotator lacks
- **WHEN** an annotator supports only `summary` and `--annotation-mode detailed` is given
- **THEN** it runs in `summary` mode after a warning

### Requirement: Annotation never changes the gate result
`auto` detecting no supported CI, or an annotator error, MUST print a warning naming what was skipped and MUST NOT change the command's return value. When the gate results JSON cannot be written, the annotator MUST still run on the in-memory results.

#### Scenario: No CI detected
- **WHEN** `--annotate` is given, the gates pass, and no supported CI is detected
- **THEN** the command writes the gate results JSON, warns that no annotator ran, and returns true

#### Scenario: Unwritable results path
- **WHEN** `--gate-result-save-path` cannot be written and `--annotate github` is given
- **THEN** the command warns, still prints the workflow commands, and returns the gates' result

### Requirement: GitHub annotate target
`--annotate` SHALL accept `github`, which runs the GitHub annotator whether or not GitHub Actions is detected.

#### Scenario: Named GitHub target
- **WHEN** `--annotate github` is given outside GitHub Actions
- **THEN** the GitHub annotator prints its workflow commands
