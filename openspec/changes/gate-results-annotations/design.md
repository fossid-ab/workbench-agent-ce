# Design

## Context

See proposal.md. `handlers/evaluate_gates.py` runs four gates: pending files (`identification.get_pending_files`), policy warnings (`policy.get_policy_warnings`), vulnerabilities (`vulnerability.list_scan_vulnerabilities`, VEX-aware) and component approvals (`approvals.get_scan_approvals`, Workbench 2026.3.0+). Each returns a `GateResult` with a count and pass/fail, but drops the rows it read. PR #53 added `GateResult.items` and `errored` for two of the gates and a `gitlab/` package (`ScanFindings`, a collector with top-match lookups, a Code Quality renderer).

## Goals / Non-Goals

**Goals:**
- One SCM-neutral model of what the gates found, built once per run.
- Severity in the review UI that matches whether the job fails, without losing how risky each finding is.
- Annotators as small, independent renderers, so adding an SCM touches no other code.

**Non-Goals:**
- Changing gate results, console output or exit codes.
- Workbench wire-schema changes.

## Decisions

### 1. Layers

```text
gates (handler) ──> GateResults model ──┬──> --gate-result-save-path  (JSON)
   services/gate_results/builder.py     └──> annotator (--annotate)   (file / job output)
                                             services/annotators/<target>.py
```

The handler keeps the rows each gate read on its `GateResult` (`items`) and marks read failures (`errored`). After the next steps it calls `build_gate_results(...)` once, writes the JSON, then runs the selected annotator on the same in-memory model. Annotators never call Workbench.

### 2. The model

`GateResults` (JSON via `to_dict()`, `schema_version: "1"`):

| Field | Meaning |
|---|---|
| `schema_version` | `"1"` |
| `generator` | `{name: "workbench-agent", version}` |
| `generated_at` | UTC ISO-8601 |
| `workbench` | `{url, version}` |
| `project`, `scan` | `{name, code}`; `scan.id` when known |
| `gates.<gate>` | For `pending_files`, `policy_warnings`, `vulnerabilities`, `component_approvals`: `{status, enabled, passed, count}`. `status` is `ok`, `failed` (read error) or `not_supported`; `enabled` is whether its `--fail-on-*` option was given |
| `overall_passed` | The command's result |
| `change` | `--annotation-mode diff` only: `{status, base, head, changed_files}`; `status` is `ok`, `not_a_change_request` or `unavailable` (with `reason`) |
| `findings[]` | See below, sorted blocking first, then by risk, kind, location path, title |

Each finding:

| Field | Meaning |
|---|---|
| `id` | Fingerprint: SHA-256 of kind and subject (path, or component name and version, or rule id). Never includes message, risk or blocking |
| `kind` | `pending_identification`, `policy_warning`, `vulnerability`, `component_approval`, `check_error` |
| `risk` | `critical`, `high`, `medium`, `low`, `info`: from content, independent of options |
| `blocking` | Whether this finding fails its gate under the options given |
| `title` | One line |
| `message` | Markdown; annotators trim it to their limits |
| `location` | `{path, begin_line, end_line}` or `null` (applies to the whole scan) |
| `component` | `{name, version}` or `null` |
| `license` | `{identifier, category}` or `null` |
| `links[]` | `{url, label}`, the Workbench page where it is resolved |
| `details` | Kind-specific: `top_match` (pending), `rule` (policy), `cves[]` (vulnerability), `approval` (status, approver, comment) |
| `in_change` | `true` when its location is a changed file, `false` otherwise (including a null location); `null` when no change was determined |

The JSON is a debug artifact: it records what the annotators were given. `schema_version` changes when a field is removed or changes meaning.

### 3. Findings per gate

| Gate | One finding per | Location |
|---|---|---|
| Pending files | Pending file | The file, line 1 |
| Policy warnings | File with a policy warning, when Workbench reports the file; otherwise policy rule with warnings | The file, line 1; `null` for a rule |
| Vulnerabilities | Component with counted CVEs (CVEs listed in `details.cves`) | The component's manifest when the row gives one; otherwise `null` |
| Component approvals | Component whose status is not `approved` | As for vulnerabilities |
| Any gate whose read failed | One `check_error` finding | `null` |

VEX-suppressed CVEs are kept in `details.cves` with their state but do not count toward the component's risk or blocking; a component whose CVEs are all suppressed produces no finding. This mirrors the gate (and `--ignore-vex` turns suppression off for both).

A `check_error` finding makes a failed read visible in the review UI, so an empty report never looks like a clean scan. It is blocking when its gate's `--fail-on-*` option is set, since the gate fails on read errors then.

### 4. Risk and blocking

**Blocking** follows the gate:

| Kind | Blocking when |
|---|---|
| `pending_identification` | `--fail-on-pending` |
| `policy_warning` | `--fail-on-policy` |
| `vulnerability` | A counted CVE is at or above `--fail-on-vuln-severity` (`other` never qualifies) |
| `component_approval` | Its status is in `--fail-on-approval-status` |
| `check_error` | Its gate's option is set |

**Risk** comes from content only:

| Kind | Risk |
|---|---|
| `pending_identification` | `high` when the top match's file or component license category is `STRONG_COPYLEFT` or `WEAK_COPYLEFT`; `low` otherwise, including no match or no lookup |
| `policy_warning` | `medium` |
| `vulnerability` | Highest counted CVE severity: `critical`, `high`, `medium`, `low`; `other` → `info` |
| `component_approval` | `rejected` → `high`; `pending`, `not_requested` → `low` |
| `check_error` | `medium` |

Annotators map the pair to their scale: a blocking finding takes the platform's top level; a non-blocking one maps by risk to a level below it. So the review UI agrees with the job outcome, and the JSON keeps the risk for any other consumer. Fingerprints never depend on either, so changing an option does not make findings look new to GitLab's base-vs-head comparison.

### 5. Top-match lookups

Pending-file risk needs each file's top KB match. The builder looks up matches for at most `TOP_MATCH_LIMIT = 100` pending files, 8 at a time (PR #53's per-file `identification.get_matches`). Files beyond the limit, and failed lookups, get no `top_match` (risk `low`); `gates.pending_files` records how many were looked up. Lookups run only when results are written (`--gate-result-save-path` or `--annotate`).

If `scans.get_results` (one call for the whole scan) carries license categories, the builder uses it instead and drops the limit; see Open Questions.

### 6. CLI

| Option | Behavior |
|---|---|
| `--gate-result-save-path PATH` | Write the gate results JSON to PATH |
| `--annotate [TARGET]` | `auto` (the default when bare), `gitlab`, `github`. Opt-in |
| `--annotate-path PATH` | Output file for annotators that write one; requires `--annotate` |
| `--annotation-mode {all,diff}` | Default `all`; `diff` scopes annotations to the change (decision 8); requires `--annotate` |
| `--diff-base REF` | Base commit or ref for `diff`, overriding detection; requires `--annotation-mode diff` |

With `--annotate` and no save path, the JSON goes to `fossid-gate-results.json` in the working directory. Results are written after the summary and next steps, whether gates pass or fail, and not after a pre-flight failure.

### 7. Annotators

`services/annotators/` holds a registry of `Annotator` classes, each with `name`, `detect(env) -> bool` and `write(results, path, env) -> AnnotationOutcome`. `auto` runs the first annotator whose `detect` is true, in registry order. Adding an SCM is a new module plus a registry entry.

| Target | Detect | Output |
|---|---|---|
| `gitlab` | `GITLAB_CI == "true"` | CodeClimate JSON array to `--annotate-path` (default `fossid-code-quality.json`) |
| `github` | `GITHUB_ACTIONS == "true"` | Workflow commands on stdout; markdown table appended to `$GITHUB_STEP_SUMMARY` when set |

**GitLab.** Per finding: `check_name` `fossid-<kind>`, `fingerprint` = `id`, `description` = title plus Workbench link, `content.body` = message, `categories` `["Security"]` for vulnerabilities and `["Compatibility"]` otherwise, `location.path`/`lines.begin` (a `null` location uses `.` line 1). Severity: blocking → `blocker`; otherwise `critical` → `critical`, `high` → `major`, `medium` → `minor`, `low`/`info` → `info`.

**GitHub.** Per finding: `::<level> file=<path>,line=<n>,title=<title>::<message>` (no `file`/`line` for a `null` location), with GitHub's escaping of `%`, CR, LF and, in properties, `:` and `,`. Level: blocking → `error`; `critical`/`high` → `warning`; else `notice`. GitHub shows a limited number of annotations per step, so at most `GITHUB_ANNOTATIONS_PER_LEVEL = 10` per level are printed, in model order, followed by a notice of how many more there are. The step summary lists every finding.

A named target runs outside its CI too (`--annotate gitlab` writes the file locally), which keeps annotators testable.

### 8. Change scope (`--annotation-mode diff`)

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

**Fallback.** Not a change request, no git, or a base missing from the clone: `change.status` records why, a warning is printed, and annotation runs as `all`.

**Path alignment.** Workbench paths are relative to the scanned root. When findings have locations and none of their paths exists in the working directory, the command warns that paths may not match the repository (for example, a scan of a subdirectory), since diff mode would then put every finding in the summary.

### 9. Failure handling

Annotation and the JSON are extra output. A write error, an annotator exception, or `auto` finding no CI prints a warning naming what was skipped; the command's return value is unchanged. The JSON is written before the annotator runs, so it exists for debugging when the annotator fails.

### 10. Reuse from PR #53

Kept: `TopMatch` fields and parsing, parallel lookups, `WorkbenchLinks.file(path)`, `GateResult.items`/`errored`, Code Quality field layout. Changed: severity moves from the renderer to the builder; the fast/full flag pair becomes the lookup limit; the optional-package check goes (annotators are part of the build); console output moves out of the collector into the handler.

## Open Questions

1. **Per-file policy warnings.** `policy.get_scan_identification_policy_warnings_info` returns rules with a finding count, not files. Find a call that lists the files (or derive them from identified files and their licenses). Until then policy findings are per rule with no location (decision 3 covers both).
2. **Manifest paths.** Whether `scans.get_dependency_analysis_results` rows give the manifest a dependency was declared in, to anchor vulnerability and approval findings.
3. **Whole-scan matches.** Whether `scans.get_results` rows carry file and component license categories, which would replace per-file lookups.
4. **GitHub limits.** Confirm the current per-step annotation limits before fixing `GITHUB_ANNOTATIONS_PER_LEVEL`.
5. **Default mode.** `all` until diff mode is proven in real pipelines; then consider `diff` on change-request events.

## Risks / Trade-offs

- [Lookup cost on large first scans] → capped at 100 files; the rest are reported with `low` risk.
- [Component findings without a location] → GitLab shows them at `.`; GitHub shows them as run-level annotations and in the step summary.
- [Shallow clones or misaligned paths in diff mode] → fallback to `all` with a warning; path-alignment warning; documented clone depth.
- [Severity depends on options] → intended; the JSON keeps content risk, and fingerprints are stable.
