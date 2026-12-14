# Spec Delta

## ADDED Requirements

### Requirement: Gate results output
With `--gate-result-save-path PATH`, the command SHALL write the gate results JSON defined by `gate-results-and-annotations` to PATH after the gate summary and next steps, whether the gates pass or fail. A pre-flight failure MUST NOT write gate results. Without `--gate-result-save-path` or `--annotate`, the command MUST NOT build gate results or look up KB matches for them. Gate results, console gate output and the return value MUST be the same with or without these options.

#### Scenario: Gates fail and results are saved
- **WHEN** a file is pending, `--fail-on-pending` is set, and `--gate-result-save-path out.json` is given
- **THEN** the command returns false and writes `out.json`

#### Scenario: Pre-flight fails
- **WHEN** the pre-flight wait fails and `--gate-result-save-path out.json` is given
- **THEN** the command returns false and writes no file

#### Scenario: No output options
- **WHEN** neither `--gate-result-save-path` nor `--annotate` is given
- **THEN** the command makes no Workbench calls beyond the gates' own and writes no file

### Requirement: Opt-in annotation
`--annotate` SHALL take an optional target: `auto`, `gitlab` or `github`; given without a value it MUST mean `auto`. Any other value MUST be a usage error. Without `--annotate`, the command MUST NOT run an annotator. With `--annotate`, the command SHALL write the gate results JSON first, to `--gate-result-save-path` when given and to `fossid-gate-results.json` in the working directory otherwise, and then run the annotator on the same results.

#### Scenario: Bare flag
- **WHEN** `--annotate` is given without a value and `GITLAB_CI` is `true`
- **THEN** the GitLab annotator runs

#### Scenario: Default results path
- **WHEN** `--annotate github` is given without `--gate-result-save-path`
- **THEN** `fossid-gate-results.json` is written before the GitHub annotator runs

#### Scenario: Unknown target
- **WHEN** `--annotate jira` is given
- **THEN** argument parsing fails with exit code 2

### Requirement: Annotator output path
`--annotate-path PATH` SHALL set the output file of an annotator that writes one. It MUST be a usage error without `--annotate`. An annotator that writes no file MUST ignore it.

#### Scenario: Path without annotate
- **WHEN** `--annotate-path cq.json` is given without `--annotate`
- **THEN** the command exits with code 2

### Requirement: Output never changes the gate result
Failing to write the gate results JSON, `auto` detecting no supported CI, or an annotator error MUST print a warning naming what was skipped and MUST NOT change the command's return value. When the JSON cannot be written, the annotator MUST still run on the in-memory results.

#### Scenario: No CI detected
- **WHEN** `--annotate` is given, the gates pass, and no supported CI is detected
- **THEN** the command writes the gate results JSON, warns that no annotator ran, and returns true

#### Scenario: Unwritable results path
- **WHEN** `--gate-result-save-path` names a directory that does not exist and cannot be created, and `--annotate gitlab` is given
- **THEN** the command warns, still writes the Code Quality file, and returns the gates' result

### Requirement: Annotation mode option
`--annotation-mode` SHALL take `all` or `diff` and default to `all`. `--diff-base REF` SHALL set the base for `diff`. `--annotation-mode` without `--annotate`, or `--diff-base` without `--annotation-mode diff`, MUST be a usage error. The annotation mode MUST NOT change gate results, the return value, or which findings the gate results JSON holds.

#### Scenario: Diff mode does not change gates
- **WHEN** a file outside the merge request is pending, `--fail-on-pending` is set, and `--annotate --annotation-mode diff` is given
- **THEN** the command returns false and the gate results JSON holds that file's finding

#### Scenario: Diff base without diff mode
- **WHEN** `--annotate --diff-base main` is given without `--annotation-mode diff`
- **THEN** the command exits with code 2
