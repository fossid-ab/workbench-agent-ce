# Design

## Context

See proposal.md. `handlers/evaluate_gates.py` runs four gates: pending files (`identification.get_pending_files`), policy warnings (`policy.get_policy_warnings`), vulnerabilities (`vulnerability.list_scan_vulnerabilities`, VEX-aware) and component approvals (`approvals.get_scan_approvals`, Workbench 2026.3.0+). Each returns a `GateResult` with a count and pass/fail, but drops the rows it read. PR #53 added `GateResult.items` and `errored` for two of the gates and a `gitlab/` package (`ScanFindings`, a collector with top-match lookups, a Code Quality renderer).

## Goals / Non-Goals

**Goals:**
- One SCM-neutral model of what the gates found, built once per run.
- Severity that matches whether the job fails, without losing how risky each finding is.
- An annotator interface small enough that adding an SCM touches no other code.

**Non-Goals:**
- Changing gate results, console output or exit codes.
- Workbench wire-schema changes.

## Decisions

### 1. Layers

```text
gates (handler) ──> GateResults model ──┬──> --gate-result-save-path  (JSON, this change)
   services/gate_results/builder.py     └──> annotators              (later changes)
                                             services/annotators/<target>.py
```

The handler keeps the rows each gate read on its `GateResult` (`items`) and marks read failures (`errored`). After the next steps it calls `build_gate_results(...)` once and writes the JSON. Annotators will run on the same in-memory model and never call Workbench.

### 2. The model

`GateResults` (JSON via `to_dict()`, `schema_version: "1"`):

| Field | Meaning |
|---|---|
| `schema_version` | `"1"` |
| `generator` | `{name: "workbench-agent", version}` |
| `generated_at` | UTC ISO-8601 |
| `workbench` | `{url, version}` |
| `project`, `scan` | `{name, code}`; `scan.id` when known |
| `gates.<gate>` | For `pending_files`, `policy_warnings`, `vulnerabilities`, `component_approvals`: `{status, enabled, passed, count}`. `status` is `ok`, `failed` (read error) or `not_supported`; `enabled` is whether its `--fail-on-*` option was given. `pending_files` adds `top_matches_looked_up` |
| `overall_passed` | The command's result |
| `findings[]` | See below, sorted blocking first, then by risk, kind, location path, title |

Each finding:

| Field | Meaning |
|---|---|
| `id` | Fingerprint: SHA-256 of kind and subject (path, component name and version, rule id, or gate). Never includes message, risk or blocking |
| `kind` | `pending_identification`, `policy_warning`, `vulnerability`, `component_approval`, `check_error` |
| `risk` | `critical`, `high`, `medium`, `low`, `info`: from content, independent of options |
| `blocking` | Whether this finding fails its gate under the options given |
| `title` | One line |
| `message` | Markdown; annotators trim it to their limits |
| `location` | `{path, begin_line, end_line}` or `null` (applies to the whole scan) |
| `component` | `{name, version}` or `null` |
| `license` | `{identifier, category}` or `null` |
| `links[]` | `{url, label}`, the Workbench page where it is resolved |
| `details` | Kind-specific: `top_match` (pending), `rule` (policy), `severity`, `suppressed_by_vex` and `components[]` with their CVEs (vulnerability), `status` and `components[]` with approver and comment (approval), `workbench_path` when the location path differs from Workbench's, `gate` and `error` (check error) |

The JSON is the annotators' input, for the agent's own annotators and for tools that read it in a later CI job. `schema_version` changes when a field is removed or changes meaning. The contract is `services/gate_results/gate-results.schema.json`, with its field reference in `schema.md` and a complete example in `gate-results.example.json`; tests validate the builder's output and the example against the schema, which is strict so that drift fails a test.

### 3. Findings per gate

| Gate | One finding per | Location |
|---|---|---|
| Pending files | Pending file | The file: a snippet's first matched block (decision 6), otherwise line 1 |
| Policy warnings | File with a policy warning, when Workbench reports the file; otherwise policy rule with findings (`policy.get_scan_policy_warnings_info_all`) | The file, line 1; `null` for a rule |
| Vulnerabilities | Severity: the components whose highest counted CVE has it (`details.components[]`, CVEs per component) | `null` |
| Component approvals | Status among `rejected`, `pending` and any status gated by `--fail-on-approval-status` | `null` |
| Any gate whose read failed | One `check_error` finding | `null` |

v1 has no source for per-file policy warnings or manifest paths (Open Questions 1 and 2), so policy findings are per rule and component findings have no location. If the per-rule read fails while the gate's count succeeded, one policy finding carries the total, so warnings the gate counted are never dropped.

Component findings are grouped because they have no file to point at: annotators place them all at the whole-report location, where 538 per-component approval findings (the live `projectmix` run, almost all `not_requested`) or 59 per-component vulnerability findings would bury the file findings and exceed GitHub's per-level annotation limits. A component appears once, under its highest counted severity, with its per-severity breakdown in the message (at most `COMPONENT_MESSAGE_LIMIT` components; all are in the details). Ungated `not_requested` components only show in the gate's counts.

A grouped finding's fingerprint is its severity or status plus its sorted component list, so GitLab shows a merge request that adds a vulnerable or rejected component as a new finding. The cost: any change in the list, including a CVE published between the base and the merge request, shows as one finding resolved and one new.

VEX-suppressed CVEs are kept in each component's CVEs with their state, but never place a component in a group or make a finding blocking. Each severity finding states how many CVEs of its severity were suppressed ("54 Critical CVEs are suppressed by VEX."); suppressed severities without a group go into one non-blocking `info` finding, "Vulnerabilities suppressed by VEX". This mirrors the gate (and `--ignore-vex` turns suppression off for both).

Paths are made repository-relative (`paths.repository_path`), because a blind scan stores them as given to `fossid-toolbox hash` less a leading `/` or `../`: `--path .` gives `./src/a.c`, an absolute path gives `home/runner/work/repo/repo/src/a.c`. Workbench's path stays in `details.workbench_path` and is used for links and lookups.

A `check_error` finding makes a failed read visible, so an empty report never looks like a clean scan. It is blocking when its gate's `--fail-on-*` option is set, since the gate fails on read errors then. An unsupported gate (approvals before 2026.3.0) has status `not_supported` and no finding.

### 4. Risk and blocking

**Blocking** follows the gate:

| Kind | Blocking when |
|---|---|
| `pending_identification` | `--fail-on-pending` |
| `policy_warning` | `--fail-on-policy` |
| `vulnerability` | Its severity is at or above `--fail-on-vuln-severity` (`other` and the VEX finding never qualify) |
| `component_approval` | Its status is in `--fail-on-approval-status` |
| `check_error` | Its gate's option is set |

**Risk** comes from content only:

| Kind | Risk |
|---|---|
| `pending_identification` | `high` when the top match's file or component license category is `STRONG_COPYLEFT` or `WEAK_COPYLEFT`; `low` otherwise, including no match or no lookup |
| `policy_warning` | `medium` |
| `vulnerability` | Its severity: `critical`, `high`, `medium`, `low`; `other` and the VEX finding → `info` |
| `component_approval` | `rejected` → `high`; `pending`, `not_requested` and any other status → `low` |
| `check_error` | `medium` |

Annotators map the pair to their scale: a blocking finding takes the platform's top level; a non-blocking one maps by risk to a level below it. Fingerprints never depend on either, so changing an option does not make findings look new to an SCM's base-vs-head comparison.

### 5. Top-match lookups

Pending-file risk needs each file's top KB match. The builder looks up matches for at most `TOP_MATCH_LIMIT = 100` pending files (in path order), 8 at a time (PR #53's per-file `identification.get_matches`). Files beyond the limit, and failed lookups, get no `top_match` (risk `low`); `gates.pending_files.top_matches_looked_up` records how many were looked up. Lookups run only when results are written.

If `scans.get_results` (one call for the whole scan) carries license categories, the builder can use it instead and drop the limit; see Open Questions.

### 6. Snippet line ranges

When a pending file's top match is `partial`, its finding is located at the lines the snippet covers in the scanned file. Sources, in order:

1. **The match row's `highlighting`** (from the same `get_matches` call): `local_highlight.blocks` are byte ranges in the scanned file. They become lines by reading the file at its path under the working directory (the CI checkout that was scanned). No extra Workbench call. Not used when the file is missing, resolves outside the working directory, or is shorter than a block (it is not the file that was scanned).
2. **`files_and_folders.get_matched_lines`** with the match's id as `client_result_id`: the `local_file` line map. `mirror_file` holds lines of the *matched* component file and is never used for the location. On 2026.1 `local_file` is often empty, which is why highlighting comes first.
3. Otherwise line 1.

Verified on Workbench 2026.3.1 (`projectmix`): in a regular scan both sources agree for every snippet top match, including matches split into several blocks; highlight byte ranges differ from character ranges in files with multibyte characters, which is why byte ranges are used. A blind scan has neither: no local highlight blocks and an empty `local_file`, since Workbench never receives the file's content, so its snippets stay at line 1.

Ranges are merged into contiguous blocks. `location` is the first block (GitLab Code Quality takes one location per finding; GitHub annotations take a line span); `details.matched_ranges` lists every block and `details.line_source` says which source was used (`highlighting`, `matched_lines` or `unavailable`). A `full` match needs no lines and stays at line 1. Only the top match is placed; other matches in the same file are not.

### 7. CLI

`--gate-result-save-path PATH` writes the gate results JSON to PATH, creating its directory. Results are written after the summary and next steps, whether gates pass or fail, and not after a pre-flight failure. Without the option, no results are built and no extra Workbench calls are made.

### 8. Annotator interface

`services/annotators/base.py` defines `Annotator` (`name`, `detect(env) -> bool`, `write(results, path, env) -> AnnotationOutcome`) and `services/annotators/__init__.py` a registry in detection order. `auto` will run the first annotator whose `detect` is true. This change registers none; `github-annotations` adds the first one with `--annotate`.

### 9. Failure handling

The JSON is extra output. A write error prints a warning naming the path; the command's return value is unchanged. A failed top-match, matched-lines or policy-rule lookup degrades the finding (decisions 3, 5 and 6) and never fails the command.

### 10. Reuse from PR #53

Kept: `TopMatch` fields and parsing, parallel lookups, `WorkbenchLinks.file(path)`, `GateResult.items`/`errored`. Changed: severity moves from the renderer to the builder; the fast/full flag pair becomes the lookup limit; the optional-package check goes; console output moves out of the collector into the handler. The Code Quality renderer moves to `gitlab-annotations`.

## Open Questions

1. **Per-file policy warnings.** (Not yet tested live: the test project has no policy.) `policy.get_scan_identification_policy_warnings_info` returns rules with a finding count, not files. Find a call that lists the files (or derive them from identified files and their licenses).
2. **Manifest paths.** `scans.get_dependency_analysis_results` rows have `manifest_path`, but on 2026.3.1 it was set on 1 of 538 rows, as a JSON list of server upload paths (`/fossid/uploads/files/scans/<id>/...`) with line numbers. Too sparse to anchor component findings yet; worth revisiting for direct dependencies.
3. **Whole-scan matches.** Answered: no. On 2026.3.1 `scans.get_results` returned 10 rows for a 661-file scan and carries no license categories or highlighting. Per-file lookups stay.
4. **Snippet lines on a live Workbench.** Answered for 2026.3.1 (decision 6). Re-check on other supported versions.
5. **Blind-scan paths.** Answered: stored as given to the toolbox, less a leading `/` or `../` (`./a.c`, `Users/.../a.c`, `projectmix/a.c`). Normalized in decision 3.

## Risks / Trade-offs

- [Lookup cost on large first scans] → capped at 100 files; the rest are reported with `low` risk.
- [Snippet lines from the checkout] → a file changed since the scan can misplace or drop the range; a block past the end of file falls back to the next source.
- [Component and policy findings without a location] → annotators show them at the platform's whole-report location.
- [Severity depends on options] → intended; the JSON keeps content risk, and fingerprints are stable.
