# Design

## Context

See proposal.md, `gate-results-output` (the model, the risk and blocking rules and the annotator interface: `detect`, `write`) and `github-annotations` (`--annotate`, `--annotate-path`, the default JSON path and failure handling).

## Decisions

### 1. GitLab annotator

Detects `GITLAB_CI == "true"`, registered after GitHub. Writes a CodeClimate JSON array to `--annotate-path` (default `fossid-code-quality.json`). Per finding: `type` `issue`, `check_name` `fossid-<kind>`, `fingerprint` = finding `id`, `description` = the finding's plain-text `summary` plus the Workbench link (the merge request widget shows it as plain text), `content.body` = message, `categories` `["Security"]` for vulnerabilities and `["Compatibility"]` otherwise, `location.path`, `location.lines.begin` and, when the finding has an end line (a snippet), `location.lines.end` (a `null` location uses `.` line 1, which GitLab links to the repository's file list).

| Finding | GitLab severity |
|---|---|
| Blocking | `blocker` |
| Risk `critical` | `critical` |
| Risk `high` | `major` |
| Risk `medium` | `minor` |
| Risk `low`, `info` | `info` |

### 2. Failure handling

`auto` finding no CI, a write error, or an annotator exception prints a warning naming what was skipped; the return value is unchanged.

## Risks / Trade-offs

- [Whole-scan findings at `.`] → GitLab needs a path per finding; `.` shows as `.:1`.

## Open Questions

1. **Annotation modes.** `github-annotations` adds `--annotation-mode {summary,detailed}` (default `summary`), `Annotator.modes` (the first is the fallback) and `Annotator.default_paths`. `detailed` is one entry per finding, as above, after top-match lookups. `summary` would mirror GitHub: one entry per gate with findings, and one per policy source, from `gates.*.summary` and the policy findings, all at `.` line 1 like any whole-scan finding, with no lookups. Either list both, or only `("detailed",)`: then a default run uses `detailed` with its lookups and no warning, and `--annotation-mode summary` warns and falls back.
