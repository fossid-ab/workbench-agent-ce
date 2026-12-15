# Design

## Context

See proposal.md, the `gate-results` spec (model; archived change `gate-results-output`), `gitlab-annotations` and `github-annotations` (the annotators whose CI base detection this change adds).

## Decisions

### 1. CLI

| Option | Behavior |
|---|---|
| `--annotation-mode diff` | Gate summaries plus inline annotations for the change; `summary` stays the default (`github-annotations`) |
| `--diff-base REF` | Base commit or ref for `diff`, overriding detection; requires `--annotation-mode diff` |

The model gains `change` (`{status, base, head, changed_files}`; `status` is `ok`, `not_a_change_request` or `unavailable` with `reason`) and per-finding `in_change` (`true`, `false`, or `null` when no change was determined). Annotators gain `change_base(env)`.

### 2. Change scope

**What it filters.** Only annotations. Gates stay scan-wide, so a pending file outside the change still fails `--fail-on-pending`, and the JSON keeps every finding with `in_change` set. Filtering is shared annotator code (`select(results, mode) -> shown, outside`), so every SCM gets it.

**Finding the change.** Each annotator says how its CI names the base commit (`change_base(env)`); the changed files are `git diff --name-only --diff-filter=d <base> HEAD`, run in the working directory. One git call works on every CI; SCM APIs would need tokens and a client per platform.

| CI | Change request when | Base |
|---|---|---|
| GitLab | `CI_PIPELINE_SOURCE == "merge_request_event"` | `HEAD^1` in a merged results pipeline (`CI_MERGE_REQUEST_EVENT_TYPE == "merged_result"`); otherwise `CI_MERGE_REQUEST_DIFF_BASE_SHA`, which is already the merge base |
| GitHub | `GITHUB_EVENT_NAME` is `pull_request` or `pull_request_target` | `HEAD^1` when `HEAD` is the PR's merge commit (two parents, the second being the event's `pull_request.head.sha`); otherwise the event's `pull_request.base.sha` |
| `--diff-base REF` | Always | `REF` |

Later annotators add their own rows (Bitbucket `BITBUCKET_PR_DESTINATION_COMMIT`, Azure `SYSTEM_PULLREQUEST_TARGETBRANCH`, Jenkins `CHANGE_TARGET`, Gerrit patchset parents). Two-dot diffs against a base that is already the merge base, or the merge commit's first parent, need only that one commit in the clone, not a merge-base search.

**Shallow clones.** `actions/checkout` fetches one commit by default; GitHub pipelines need `fetch-depth: 2`. GitLab needs enough `GIT_DEPTH` to contain the base. The agent does not fetch; a missing base is `unavailable`.

**Findings outside the change.** They collapse into one summary annotation at the whole-scan location: "N findings outside this change (B blocking)", with the scan's Workbench link. It is blocking when any of them is, and otherwise takes their highest risk, so a job failing on an untouched file still shows why. Its fingerprint is the constant `outside-change`, so GitLab tracks it as one finding across runs. A component finding is in the change only when its manifest is a changed file; one with a null location is always outside, so the same rejected component is not re-annotated on every MR. The GitHub step summary still lists every finding, with the outside ones in their own section.

**Fallback.** Not a change request, no git, or a base missing from the clone: `change.status` records why, a warning is printed, and annotation runs as `summary`.

**Path alignment.** Workbench paths are relative to the scanned root. When findings have locations and none of their paths exists in the working directory, the command warns that paths may not match the repository (for example, a scan of a subdirectory), since diff mode would then put every finding in the summary.

## Open Questions

1. Confirm `HEAD^1` behavior in GitLab merged results pipelines and GitHub `pull_request` / `pull_request_target` checkouts.
2. Default mode: `summary` until diff mode is proven in real pipelines; then consider `diff` on change-request events.

## Risks / Trade-offs

- [Shallow clones or misaligned paths] → fallback to `summary` with a warning; path-alignment warning; documented clone depth.
