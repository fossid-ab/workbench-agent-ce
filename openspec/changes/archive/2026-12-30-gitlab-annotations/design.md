# Design

## Context

See proposal.md, `gate-results` (the model and the risk and blocking rules) and `github-annotations` (`--annotate`, `--annotation-file-path`, `--annotation-mode`, the annotator interface with `modes` and `default_paths`, gate notes, the default JSON path and failure handling).

## Decisions

### 1. GitLab annotator

Detects `GITLAB_CI == "true"`, registered after GitHub. Writes a CodeClimate JSON array to `--annotation-file-path` (default `fossid-code-quality.json`). Per finding: `type` `issue`, `check_name` `fossid-<kind>`, `fingerprint` = finding `id`, `description` = the finding's plain-text `summary` plus the Workbench link (the merge request widget shows it as plain text), `content.body` = message, `categories` `["Security"]` for vulnerabilities and `["Compatibility"]` otherwise, `location.path`, `location.lines.begin` and, when the finding has an end line (a snippet), `location.lines.end` (a `null` location uses `.` line 1, which GitLab links to the repository's file list).

| Finding | GitLab severity |
|---|---|
| Blocking | `blocker` |
| Risk `critical` | `critical` |
| Risk `high` | `major` |
| Risk `medium` | `minor` |
| Risk `low`, `info` | `info` |

### 2. Modes

`modes = ("summary", "detailed")`, both written to `fossid-code-quality.json` (`default_paths`). `summary` is PR #53's fast report: no lookups beyond the gates' own reads.

- `detailed`: one entry per finding, as in decision 1.
- `summary`: one entry per gate note (`services/annotators/notes.py`, shared with GitHub): at most five, at `.` line 1. `check_name` `fossid-<gate>`, `fingerprint` = the note's `id`, `description` = the note's summary plus its first link, `content.body` = the summary and every link, severity from the note's blocking flag and highest risk, as in the table above.

### 3. Failure handling

`auto` finding no CI, a write error, or an annotator exception prints a warning naming what was skipped; the return value is unchanged.

## Risks / Trade-offs

- [Whole-scan findings at `.`] → GitLab needs a path per finding; `.` shows as `.:1`.
- [Summary fingerprints are per gate] → The merge request widget lists entries new or resolved against the target branch's report, so a gate that already fails there shows as unchanged even when its count moves. The fingerprint stays per gate so entries don't churn on every count change; the full report keeps the current summary.
- [`check_name` is the finding's `kind`, not its `rule_id`] → `fossid-vulnerability` rather than `fossid-vulnerability/critical`: one stable label per type of finding, with the severity column carrying the level. GitLab tracks entries by `fingerprint`, so the label changes nothing in the widget.
