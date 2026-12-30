# Spec Delta

## ADDED Requirements

### Requirement: Annotation mode option
`--annotation-mode` SHALL also take `diff`. `--diff-base REF` SHALL set the base for `diff`. `--diff-base` without `--annotation-mode diff` MUST be a usage error. `diff` SHALL look up and hold the findings that `detailed` does, and MUST NOT change the gates or the return value.

#### Scenario: Diff mode does not change gates
- **WHEN** a file outside the merge request is pending, `--fail-on-pending` is set, and `--annotate json --annotation-mode diff` is given
- **THEN** the command returns false and the gate results JSON holds that file's finding

#### Scenario: Diff base without diff mode
- **WHEN** `--annotate --diff-base main` is given without `--annotation-mode diff`
- **THEN** the command exits with code 2

### Requirement: Change detection
In `diff` mode the changed files SHALL be the paths `git diff --name-only --diff-filter=d <base> HEAD` lists in the working directory. The base MUST be `--diff-base` when given, and otherwise the one the selected annotator names for its CI. The agent MUST NOT fetch git history.

#### Scenario: Explicit base
- **WHEN** `--annotation-mode diff --diff-base origin/main` is given
- **THEN** the changed files are those between `origin/main` and `HEAD`

### Requirement: Diff-scoped annotations
In `diff` mode with a determined change, annotators SHALL show the gate notes and the findings with `in_change` true, and SHALL add one summary annotation at the whole-scan location for the rest, giving how many there are, with the scan's Workbench link. It MUST be blocking, because every finding fails the job. Its fingerprint MUST be `outside-change`. With no findings outside the change, there MUST be no summary.

#### Scenario: Blocking file outside the change
- **WHEN** the only finding is a pending file the merge request does not touch
- **THEN** the GitLab report holds the pending files note and one `blocker` entry at `.` saying that 1 finding is outside this change

### Requirement: Diff mode fallback
When the run is not a change request, git is unavailable, or the base is not in the clone, the change MUST be recorded with that status, a warning MUST be printed, and annotation MUST run as in `summary` mode.

#### Scenario: Shallow clone
- **WHEN** `--annotation-mode diff` is given and the base commit is not in the clone
- **THEN** the command warns that the change could not be determined and shows the gate notes only

### Requirement: Path alignment warning
In `diff` mode, when findings have locations and none of their paths exists in the working directory, the command SHALL warn that finding paths may not match the repository.

#### Scenario: Scan of a subdirectory
- **WHEN** every pending path is relative to `src/` but the job runs at the repository root
- **THEN** the command warns that finding paths may not match the repository
