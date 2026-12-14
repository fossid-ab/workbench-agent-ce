# Spec Delta

## ADDED Requirements

### Requirement: Opt-in annotation
`--annotate` SHALL take an optional target: `auto` or a registered annotator's name; given without a value it MUST mean `auto`. Any other value MUST be a usage error. Without `--annotate`, the command MUST NOT run an annotator. With `--annotate`, the command SHALL write the gate results JSON first, to `--gate-result-save-path` when given and to `fossid-gate-results.json` in the working directory otherwise, and then run the annotator on the same results.

#### Scenario: Bare flag
- **WHEN** `--annotate` is given without a value and `GITLAB_CI` is `true`
- **THEN** the GitLab annotator runs

#### Scenario: Default results path
- **WHEN** `--annotate gitlab` is given without `--gate-result-save-path`
- **THEN** `fossid-gate-results.json` is written before the GitLab annotator runs

#### Scenario: Unknown target
- **WHEN** `--annotate jira` is given
- **THEN** argument parsing fails with exit code 2

### Requirement: Annotator output path
`--annotate-path PATH` SHALL set the output file of an annotator that writes one. It MUST be a usage error without `--annotate`. An annotator that writes no file MUST ignore it.

#### Scenario: Path without annotate
- **WHEN** `--annotate-path cq.json` is given without `--annotate`
- **THEN** the command exits with code 2

### Requirement: Annotation never changes the gate result
`auto` detecting no supported CI, or an annotator error, MUST print a warning naming what was skipped and MUST NOT change the command's return value. When the gate results JSON cannot be written, the annotator MUST still run on the in-memory results.

#### Scenario: No CI detected
- **WHEN** `--annotate` is given, the gates pass, and no supported CI is detected
- **THEN** the command writes the gate results JSON, warns that no annotator ran, and returns true

#### Scenario: Unwritable results path
- **WHEN** `--gate-result-save-path` cannot be written and `--annotate gitlab` is given
- **THEN** the command warns, still writes the Code Quality file, and returns the gates' result
