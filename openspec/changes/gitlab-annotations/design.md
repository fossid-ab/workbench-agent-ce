# Design

## Context

See proposal.md and `gate-results-output`, which defines the model, the risk and blocking rules and the annotator interface (`detect`, `write`).

## Decisions

### 1. CLI

| Option | Behavior |
|---|---|
| `--annotate [TARGET]` | `auto` (the default when bare) or a registered annotator name. Choices come from the registry. Opt-in |
| `--annotate-path PATH` | Output file for annotators that write one; requires `--annotate` |

With `--annotate` and no save path, the JSON goes to `fossid-gate-results.json` in the working directory, written before the annotator runs so it exists for debugging when the annotator fails. A named target runs outside its CI too (`--annotate gitlab` writes the file locally), which keeps annotators testable.

### 2. GitLab annotator

Detects `GITLAB_CI == "true"`. Writes a CodeClimate JSON array to `--annotate-path` (default `fossid-code-quality.json`). Per finding: `type` `issue`, `check_name` `fossid-<kind>`, `fingerprint` = finding `id`, `description` = the finding's plain-text `summary` plus the Workbench link (the merge request widget shows it as plain text), `content.body` = message, `categories` `["Security"]` for vulnerabilities and `["Compatibility"]` otherwise, `location.path`, `location.lines.begin` and, when the finding has an end line (a snippet), `location.lines.end` (a `null` location uses `.` line 1, which GitLab links to the repository's file list).

| Finding | GitLab severity |
|---|---|
| Blocking | `blocker` |
| Risk `critical` | `critical` |
| Risk `high` | `major` |
| Risk `medium` | `minor` |
| Risk `low`, `info` | `info` |

### 3. Failure handling

`auto` finding no CI, a write error, or an annotator exception prints a warning naming what was skipped; the return value is unchanged.

## Risks / Trade-offs

- [Whole-scan findings at `.`] → GitLab needs a path per finding; `.` shows as `.:1`.
