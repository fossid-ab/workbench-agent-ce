# Spec Delta

## ADDED Requirements

### Requirement: Change detection
In `diff` mode the changed files SHALL be the paths `git diff --name-only --diff-filter=d <base> HEAD` lists in the working directory. The base MUST be `--diff-base` when given, and otherwise the one the selected annotator names for its CI. The agent MUST NOT fetch git history.

#### Scenario: Explicit base
- **WHEN** `--annotation-mode diff --diff-base origin/main` is given
- **THEN** the changed files are those between `origin/main` and `HEAD`

### Requirement: GitLab change base
The GitLab annotator SHALL treat a run as a change request when `CI_PIPELINE_SOURCE` is `merge_request_event`. Its base MUST be `HEAD^1` in a merged results pipeline and `CI_MERGE_REQUEST_DIFF_BASE_SHA` otherwise.

#### Scenario: GitLab merge request pipeline
- **WHEN** `CI_PIPELINE_SOURCE` is `merge_request_event` in a pipeline that is not merged results
- **THEN** the changed files are those between `CI_MERGE_REQUEST_DIFF_BASE_SHA` and `HEAD`

### Requirement: GitHub change base
The GitHub annotator SHALL treat a run as a change request when `GITHUB_EVENT_NAME` is `pull_request` or `pull_request_target`. Its base MUST be `HEAD^1` when `HEAD` is the pull request's merge commit, and the event's `pull_request.base.sha` otherwise.

#### Scenario: GitHub pull request merge commit
- **WHEN** `GITHUB_EVENT_NAME` is `pull_request` and `HEAD` is the pull request's merge commit
- **THEN** the changed files are those between `HEAD^1` and `HEAD`

### Requirement: Diff-scoped annotations
In `diff` mode with a determined change, annotators MUST annotate only findings with `in_change` true, and SHALL add one summary annotation at the whole-scan location for the rest, giving how many there are and how many are blocking, with the scan's Workbench link. The summary MUST be blocking when any finding it covers is blocking, and otherwise take their highest risk. Its fingerprint MUST be `outside-change`. With no findings outside the change, there MUST be no summary.

#### Scenario: Blocking file outside the change
- **WHEN** the only finding is a blocking pending file the merge request does not touch
- **THEN** the GitLab report holds one `blocker` entry at `.` saying 1 finding outside this change is blocking

### Requirement: Diff mode fallback
When the run is not a change request, git is unavailable, or the base is not in the clone, the change MUST be recorded with that status, a warning MUST be printed, and annotation MUST run as in `summary` mode.

#### Scenario: Shallow clone
- **WHEN** `--annotation-mode diff` is given and the base commit is not in the clone
- **THEN** the command warns that the change could not be determined and annotates every finding

### Requirement: Path alignment warning
In `diff` mode, when findings have locations and none of their paths exists in the working directory, the command SHALL warn that finding paths may not match the repository.

#### Scenario: Scan of a subdirectory
- **WHEN** every pending path is relative to `src/` but the job runs at the repository root
- **THEN** the command warns that finding paths may not match the repository

### Requirement: GitHub step summary in diff mode
In `diff` mode with a determined change, the GitHub step summary SHALL still list every finding, with findings outside the change in their own section.

#### Scenario: Summary keeps outside findings
- **WHEN** one finding is in the change and two are outside it
- **THEN** the step summary lists all three, the two outside ones under their own heading
