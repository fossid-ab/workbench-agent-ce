# Design

## Context

See proposal.md, `gate-results-output` (model, annotator interface) and `gitlab-annotations` (`--annotate`).

## Decisions

### 1. Workflow commands

Per finding: `::<level> file=<path>,line=<begin>,endLine=<end>,title=<title>::<message>` (`endLine` only when the finding has one, as snippets do), with no `file`/`line` for a `null` location (a run-level annotation). GitHub's escaping applies: `%`, CR and LF everywhere, and `:` and `,` in properties.

| Finding | Level |
|---|---|
| Blocking | `error` |
| Risk `critical`, `high` | `warning` |
| Risk `medium`, `low`, `info` | `notice` |

### 2. Limits and summary

GitHub shows a limited number of annotations per step, so at most `GITHUB_ANNOTATIONS_PER_LEVEL = 10` commands per level are printed, in model order, then one notice of how many more there are. When `GITHUB_STEP_SUMMARY` is set, a markdown table of every finding (severity, title, location, Workbench link) is appended to it. `--annotate-path` is ignored.

### 3. Detection

`GITHUB_ACTIONS == "true"`, registered after GitLab.

## Open Questions

1. Confirm GitHub's current per-step annotation limits before fixing `GITHUB_ANNOTATIONS_PER_LEVEL`.
